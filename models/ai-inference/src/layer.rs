//! 원문: Furiosa NPU 패치본 SDK 2026.3.0의 site-packages/furiosa/models/.
//! 인용한 Python 21개 파일은 설치된 SDK 2026.4.0b7과 바이트 단위로 일치한다.
//! 아래 좌표는 Python 연산 또는 그 연산의 Rust 저장공간·형상 어댑터를 가리킨다.
//! Q2 = language/architecture/qwen2.py.
//! ATT = core/attention/ops/scaled_dot_product.py.
//! BACKEND = core/attention/backends/llm.py.
//! ROPE = core/operators/rotary_embedding.py.
//! NORM = core/operators/layernorm.py.
//! LINEAR = core/operators/linear.py.
//! EMBED = core/operators/vocab_embedding.py.
//! MASK = core/attention/ops/attention_mask.py.
//! FIRST = Qwen binary_bundle.zip/7482236ed330efa3c9df12377cc7f3a5.edf의 PE payload.
//! MID = Qwen binary_bundle.zip/b0377e65585f5c0f9658b0978b5ddf50.edf의 PE payload.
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

//! Qwen 명령 대조: benchmarks/furiosa-fields-20261013T122400/qwen-result.json.
//! 이 대조의 동일 범위는 TUC 명령 기능이며, 전체 텐서 프로그램·출력은 별도 판정한다.
//! FP32 Qwen 실행 대조: benchmarks/furiosa-serving-commit-20261013T182500/qwen-instructions.json.
//! run 3794433의 RNGD 0000:9d:00.0, PE 0–3에서 16/16 요청·64 토큰 완료.
//! 토큰열 14/16, logprob 비트열 0/16 일치; 아래 원시 연산의 일치 범위와 함께 읽는다.

//! The building blocks every decoder of the `transformers` family repeats,
//! one `wasm_direct_core::math::op` call per reference operator, in the
//! reference order and dtypes: `nn.Linear`, `nn.Embedding`, the RMS norm,
//! the rotary embedding of `modeling_rope_utils` and its application,
//! `repeat_kv`, the static key and value cache, and the causal and
//! sliding-window masks.

use alloc::vec::Vec;

use wasm_direct_core::math::{
    kernel::{code, fold, ln64},
    op::{self, Tensor, View},
};

use crate::{
    config::{Value, flag, real},
    consts::layer::*,
    model::Tensors,
};

/// One published tensor by name.
pub fn parameter(tensors: &Tensors, name: &str) -> Option<View> {
    // 원문 core/layers/linear.py:117-118; 등록한 parameter의 이름→View 바인딩 어댑터.
    // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
    tensors.get(name).copied()
}

/// A BF16 tensor of zeros (`torch.zeros`): one `Fill` row writes every
/// element of fresh storage.
pub fn zeros(extents: &[usize]) -> Option<Tensor> {
    // 원문 BACKEND:180-217; 연속 KV 저장소 초기화는 Rust 어댑터.
    // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
    let mut tensor = Tensor::empty(code::BF16, extents);
    // 원문 BACKEND:180-217; 연속 KV 저장소 초기화는 Rust 어댑터.
    // RNGD: DMA_W→WAIT 전송·간접 선택. Fill·Arange는 상수 staging.
    op::full(tensor.out(), 0.0).ok()?;
    // 원문 BACKEND:180-217; 연속 KV 저장소 초기화는 Rust 어댑터.
    // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
    Some(tensor)
}

/// `nn.Linear`: `x @ weightᵀ + bias`.
pub struct Linear {
    /// `[out, in]`.
    pub weight: View,
    /// `[out]`.
    pub bias: Option<View>,
}

impl Linear {
    /// Binds `{name}.weight` and, when `bias` holds, `{name}.bias`.
    pub fn new(tensors: &Tensors, name: &str, bias: bool) -> Option<Self> {
        let bias = if bias {
            // 원문 core/layers/linear.py:109-118.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            Some(parameter(tensors, &alloc::format!("{name}.bias"))?)
        } else {
            None
        };
        // 원문 core/layers/linear.py:109-118.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(Self {
            // 원문 core/layers/linear.py:109-118.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            weight: parameter(tensors, &alloc::format!("{name}.weight"))?,
            bias,
        })
    }

    /// `F.linear(x, weight, bias)`.
    pub fn forward(&self, x: View) -> Option<Tensor> {
        // 원문 LINEAR:134.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let mut shape = x.sizes().to_vec();
        // 원문 LINEAR:134.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        *shape.last_mut()? = self.weight.extents[0];
        // 원문 LINEAR:134.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut y = Tensor::empty(code::BF16, &shape);
        // 원문 LINEAR:134; FIRST PC 0xfbc ↔ run 3794433 stage-00003 PC 0xb34의 TUC 쓰기.
        // RNGD DPE EXEC(0x20000027) 기능 동일; 타일·누산·출력 차이는 FP32 Qwen 대조 참조.
        op::linear(y.out(), x, self.weight, self.bias).ok()?;
        // 원문 LINEAR:134.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(y)
    }

    /// Projection kept in FP32 through the caller's activation or residual.
    pub fn forward_f32(&self, x: View) -> Option<Tensor> {
        // 원문 LINEAR:134; Qwen MID의 gate·O·down은 다음 연산까지 FP32를 유지한다.
        // CPU: 출력 extent 계산. 실제 dtype·commit은 아래 linear의 출력 View가 결정한다.
        let mut shape = x.sizes().to_vec();
        // 원문 LINEAR:134; [*,in]→[*,out]의 Rust 형상 어댑터.
        // CPU: weight의 출력 행 수를 출력 형상에 기록한다.
        *shape.last_mut()? = self.weight.extents[0];
        // 원문 Q2:101,224,319,324; MID Main 0xfb50·0xbc70·0x114a8의 FP32 입력 경계.
        // CPU 할당; 채택 stage는 RNGD DPE의 FP32 결과를 activation·residual에 전달한다.
        let mut y = Tensor::empty(code::F32, &shape);
        // 원문 LINEAR:134; MID Main 0xfb50·0xbc70·0x114a8에 들어가는 dot 값.
        // RNGD DMA_W/LOADSFR→EXEC(TRF/DPE)→WAIT; FP32 유지, 최종 BF16 저장은 호출자가 지정한다.
        op::linear(y.out(), x, self.weight, self.bias).ok()?;
        // 원문 LINEAR:134의 결과를 소유한 Rust 반환값.
        // CPU: 소유권 전달; NPU 결과의 실제 수치 판정은 모델의 serving 비교에 기록한다.
        Some(y)
    }
}

/// `nn.Embedding`.
pub struct Embedding {
    /// `[vocab, hidden]`.
    pub weight: View,
}

impl Embedding {
    /// Binds `{name}.weight`.
    pub fn new(tensors: &Tensors, name: &str) -> Option<Self> {
        // 원문 EMBED:98-103.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(Self {
            // 원문 EMBED:98-103.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            weight: parameter(tensors, &alloc::format!("{name}.weight"))?,
        })
    }

    /// The rows of `input_ids` (any shape of integer ids), one hidden row
    /// each.
    pub fn forward(&self, input_ids: View) -> Option<Tensor> {
        // 원문 EMBED:118.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let mut shape = input_ids.sizes().to_vec();
        // 원문 EMBED:118.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        shape.push(self.weight.extents[1]);
        // 원문 EMBED:118.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut out = Tensor::empty(code::BF16, &shape);
        // 원문 EMBED:118.
        // RNGD: DMA_W→WAIT 전송·간접 선택. Fill·Arange는 상수 staging.
        op::embedding(out.out(), self.weight, input_ids).ok()?;
        // 원문 EMBED:118.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(out)
    }
}

/// The input ids of one step as `[1, tokens]` 64-bit integers.
pub fn input_ids(tokens: &[usize]) -> Option<Tensor> {
    let ids = tokens
        // 원문 Q2:566-591; 토큰 배열→I64 텐서는 Rust 입력 어댑터.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        .iter()
        // 원문 Q2:566-591; 토큰 배열→I64 텐서는 Rust 입력 어댑터.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        .map(|&token| i64::try_from(token).ok())
        .collect::<Option<Vec<_>>>()?;
    // 원문 Q2:566-591; 토큰 배열→I64 텐서는 Rust 입력 어댑터.
    // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
    Some(Tensor::from_i64(&[1, ids.len()], &ids))
}

/// The RMS norm of the `transformers` decoders.
pub struct RmsNorm {
    /// `[hidden]`.
    pub weight: View,
    /// The normalization floor.
    pub variance_epsilon: f64,
}

impl RmsNorm {
    /// Binds `name`, the weight itself.
    pub fn new(tensors: &Tensors, name: &str, eps: f64) -> Option<Self> {
        // 원문 NORM:61-64.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(Self {
            // 원문 NORM:61-64.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            weight: parameter(tensors, name)?,
            variance_epsilon: eps,
        })
    }

    /// `hidden_states * torch.rsqrt(hidden_states.pow(2).mean(-1,
    /// keepdim=True) + eps)` in binary32.
    fn normalized(&self, hidden_states: View) -> Option<Tensor> {
        // 원문 NORM:84-88.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let shape = hidden_states.sizes();
        // 원문 NORM:84-88.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let last = shape.len() - 1;
        // 원문 NORM:84-88.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let mut kept = shape.to_vec();
        kept[last] = 1;
        // hidden_states = hidden_states.to(torch.float32)
        // 원문 NORM:84-88.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut hidden = Tensor::empty(code::F32, shape);
        // 원문 NORM:84-88.
        // RNGD: 복사 DMA_W/WAIT; 형 변환 EXEC(0x2b) fetch/commit.
        op::copy(hidden.out(), hidden_states).ok()?;
        // variance = hidden_states.pow(2).mean(-1, keepdim=True)
        // 원문 NORM:87.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut squared = Tensor::empty(code::F32, shape);
        // 원문 NORM:87.
        // RNGD: LOADSFR→EXEC(0x2b), Mul0(x,x)→WAIT
        op::pow_scalar(squared.out(), hidden.view(), 2.0).ok()?;
        // 원문 NORM:87.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut variance = Tensor::empty(code::F32, &kept);
        // 원문 NORM:87; FP32 mean. fold는 입력·출력의 FP32 누산 descriptor를 유지.
        // RNGD: LOADSFR→EXEC(0x20b/0x2b), VRU(Add)→Div→WAIT.
        op::fold(variance.out(), squared.view(), &[last], true, fold::MEAN)
            .ok()?;
        // hidden_states = hidden_states * torch.rsqrt(variance +
        // self.variance_epsilon)
        // 원문 NORM:88.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut shifted = Tensor::empty(code::F32, &kept);
        // 원문 NORM:88.
        // RNGD: LOADSFR→EXEC(0x2b), FMA(Add)/stream Clip(AddF)→WAIT
        op::add_scalar(
            // 원문 NORM:88.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            shifted.out(),
            // 원문 NORM:88.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            variance.view(),
            self.variance_epsilon,
            1.0,
        )
        // 원문 NORM:88.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        .ok()?;
        // 원문 NORM:88.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut inverse = Tensor::empty(code::F32, &kept);
        // 원문 NORM:88; FIRST Main 0x9468 ↔ run 3794433 stage-00016 상수 Main 0x2dd1500.
        // RNGD FP32 fetch·FPU_SQRT(mode 2) 기능 동일; 뒤의 Div·누산·FP32 저장은 FP32 Qwen 대조 참조.
        op::rsqrt(inverse.out(), shifted.view()).ok()?;
        // 원문 NORM:88.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut scaled = Tensor::empty(code::F32, shape);
        // 원문 NORM:88.
        // RNGD: LOADSFR→EXEC(0x2b), Mul0/stream FMA(MulF)→WAIT
        op::mul(scaled.out(), hidden.view(), inverse.view()).ok()?;
        // 원문 NORM:88.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(scaled)
    }

    /// RMS normalization with the weight applied after the cast back:
    /// `self.weight * hidden_states.to(input_dtype)`.
    pub fn forward(&self, hidden_states: View) -> Option<Tensor> {
        // 원문 NORM:97-98.
        // CPU 호출→RNGD VRU 합산·FPU_SQRT·Div·Mul0. 경계는 layer.rs.
        let scaled = self.normalized(hidden_states)?;
        // 원문 NORM:97-98.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let shape = hidden_states.sizes();
        // 원문 NORM:97-98.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut narrowed = Tensor::empty(code::BF16, shape);
        // 원문 NORM:97-98.
        // RNGD: 복사 DMA_W/WAIT; 형 변환 EXEC(0x2b) fetch/commit.
        op::copy(narrowed.out(), scaled.view()).ok()?;
        // 원문 NORM:97-98.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut out = Tensor::empty(code::BF16, shape);
        // 원문 NORM:97-98.
        // RNGD: LOADSFR→EXEC(0x2b), Mul0/stream FMA(MulF)→WAIT
        op::mul(out.out(), self.weight, narrowed.view()).ok()?;
        // 원문 NORM:97-98.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(out)
    }

    /// RMS normalization with the weight applied before the cast back:
    /// `(self.weight * hidden_states).to(input_dtype)`, the weight multiplied
    /// in binary32.
    pub fn forward_wide(&self, hidden_states: View) -> Option<Tensor> {
        // 원문 NORM:93-95.
        // CPU 호출→RNGD VRU 합산·FPU_SQRT·Div·Mul0. 경계는 layer.rs.
        let scaled = self.normalized(hidden_states)?;
        // 원문 NORM:93-95.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let shape = hidden_states.sizes();
        // 원문 NORM:93-95.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut weighted = Tensor::empty(code::F32, shape);
        // 원문 NORM:93-95.
        // RNGD: LOADSFR→EXEC(0x2b), Mul0/stream FMA(MulF)→WAIT
        op::mul(weighted.out(), self.weight, scaled.view()).ok()?;
        // 원문 NORM:93-95.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut out = Tensor::empty(code::BF16, shape);
        // 원문 NORM:93-95.
        // RNGD: 복사 DMA_W/WAIT; 형 변환 EXEC(0x2b) fetch/commit.
        op::copy(out.out(), weighted.view()).ok()?;
        // 원문 NORM:93-95.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(out)
    }
}

/// The scaling `rope_type` names.
#[derive(Copy, Clone, Debug)]
pub enum Scaling {
    /// `_compute_default_rope_parameters`.
    Default,
    /// Furiosa `Llama3RotaryEmbeddingOp._compute_inv_freq`.
    Llama3 {
        /// Interpolation of the long wavelengths.
        factor: f64,
        /// Lower transition frequency.
        low_freq_factor: f64,
        /// Upper transition frequency.
        high_freq_factor: f64,
        /// Context used to define the transition wavelengths.
        original_max_position_embeddings: f64,
    },
    /// `_compute_yarn_parameters`.
    Yarn {
        /// The interpolation factor.
        factor: f64,
        /// The fast correction bound.
        beta_fast: f64,
        /// The slow correction bound.
        beta_slow: f64,
        /// The context the trained frequencies cover.
        original_max_position_embeddings: f64,
        /// Whether the correction range rounds to whole dimensions.
        truncate: bool,
    },
}

/// The rotary parameters of `config.json`.
#[derive(Copy, Clone, Debug)]
pub struct Rope {
    /// The frequency base.
    pub theta: f64,
    /// The frequency scaling.
    pub scaling: Scaling,
}

impl Rope {
    /// Reads `rope_theta` and `rope_scaling` (or `rope_parameters`).
    pub fn parse(value: &Value) -> Option<Self> {
        let rope = value
            // 원문 ROPE:762-785; JSON 파싱은 Rust 설정 어댑터.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            .get("rope_scaling")
            // 원문 ROPE:762-785; JSON 파싱은 Rust 설정 어댑터.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            .or_else(|| value.get("rope_parameters"))
            // 원문 ROPE:762-785; JSON 파싱은 Rust 설정 어댑터.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            .filter(|rope| !rope.is_null());
        // 원문 ROPE:762-785; JSON 파싱은 Rust 설정 어댑터.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let theta = real(value, "rope_theta")
            // 원문 ROPE:762-785; JSON 파싱은 Rust 설정 어댑터.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            .or_else(|| rope.and_then(|rope| real(rope, "rope_theta")))?;
        // 원문 ROPE:762-785; JSON 파싱은 Rust 설정 어댑터.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let kind = rope.and_then(|rope| {
            // 원문 ROPE:762-785; JSON 파싱은 Rust 설정 어댑터.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            rope.get("rope_type")
                // 원문 ROPE:762-785; JSON 파싱은 Rust 설정 어댑터.
                // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
                .or_else(|| rope.get("type"))
                // 원문 ROPE:762-785; JSON 파싱은 Rust 설정 어댑터.
                // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
                .and_then(Value::as_str)
        });
        // 원문 ROPE:762-785; JSON 파싱은 Rust 설정 어댑터.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let scaling = match (rope, kind) {
            // 원문 ROPE:762-785; JSON 파싱은 Rust 설정 어댑터.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            (Some(rope), Some(ROPE_YARN)) => Scaling::Yarn {
                // 원문 ROPE:762-785; JSON 파싱은 Rust 설정 어댑터.
                // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
                factor: real(rope, "factor")?,
                // 원문 ROPE:762-785; JSON 파싱은 Rust 설정 어댑터.
                // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
                beta_fast: real(rope, "beta_fast").unwrap_or(YARN_BETA_FAST),
                // 원문 ROPE:762-785; JSON 파싱은 Rust 설정 어댑터.
                // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
                beta_slow: real(rope, "beta_slow").unwrap_or(YARN_BETA_SLOW),
                // 원문 ROPE:762-785; JSON 파싱은 Rust 설정 어댑터.
                // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
                original_max_position_embeddings: real(
                    rope,
                    "original_max_position_embeddings",
                )?,
                // 원문 ROPE:762-785; JSON 파싱은 Rust 설정 어댑터.
                // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
                truncate: flag(rope, "truncate").unwrap_or(true),
            },
            // 원문 ROPE:659-662; CPU: 모델 설정을 읽는 초기화 단계.
            (Some(rope), Some("llama3")) => Scaling::Llama3 {
                // 원문 ROPE:660; CPU JSON 필드, NPU 명령 없음.
                factor: real(rope, "factor").unwrap_or(1.0),
                // 원문 ROPE:661; CPU JSON 필드, NPU 명령 없음.
                low_freq_factor: real(rope, "low_freq_factor").unwrap_or(1.0),
                // 원문 ROPE:662; CPU JSON 필드, NPU 명령 없음.
                high_freq_factor: real(rope, "high_freq_factor").unwrap_or(1.0),
                // 원문 ROPE:659; CPU JSON 필드, NPU 명령 없음.
                original_max_position_embeddings: real(
                    rope,
                    "original_max_position_embeddings",
                )?,
            },
            _ => Scaling::Default,
        };
        // 원문 ROPE:762-785; JSON 파싱은 Rust 설정 어댑터.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(Self { theta, scaling })
    }
}

// 원문 ROPE:664-687; called by the CPU checkpoint initializer.
fn llama3_frequencies(
    inv: View,
    factor: f64,
    low: f64,
    high: f64,
    original: f64,
) -> Option<Tensor> {
    // 원문 ROPE:664; CPU 초기화: 모든 주파수 중간값은 FP32.
    let tensor = || Tensor::empty(code::F32, inv.sizes());
    // 원문 ROPE:669; CPU 초기화: 분자 2π의 FP32 상수 공간.
    let mut numerator = tensor();
    // 원문 ROPE:669; CPU 초기화: PyTorch 스칼라를 FP32 텐서로 표현.
    op::full(numerator.out(), 2.0 * core::f64::consts::PI).ok()?;
    // 원문 ROPE:669; CPU 초기화: wavelength 결과 공간.
    let mut wavelength = tensor();
    // 원문 ROPE:669; CPU FP32 Div(2π, inv_freq), NPU 실행 전 cache 구성.
    op::div(wavelength.out(), numerator.view(), inv).ok()?;
    // 원문 ROPE:672-676; CPU 초기화: 전이 구간 보간 계수.
    let mut smooth = tensor();
    if low == high {
        // 원문 ROPE:676; CPU 초기화: 동일 경계의 smooth=0.
        op::full(smooth.out(), 0.0).ok()?;
    } else {
        // 원문 ROPE:672; CPU 초기화: original 문맥 길이의 FP32 값.
        op::full(numerator.out(), original).ok()?;
        // 원문 ROPE:672; CPU 초기화: original/wavelength 저장공간.
        let mut cycles = tensor();
        // 원문 ROPE:672; CPU FP32 Div.
        op::div(cycles.out(), numerator.view(), wavelength.view()).ok()?;
        // 원문 ROPE:672; CPU 초기화: 차이 저장공간.
        let mut shifted = tensor();
        // 원문 ROPE:672; CPU FP32 Sub; Python의 괄호 순서 유지.
        op::sub_scalar(shifted.out(), cycles.view(), low, 1.0).ok()?;
        // 원문 ROPE:672-674; CPU FP32 Div로 smooth 계산.
        op::div_scalar(smooth.out(), shifted.view(), high - low).ok()?;
    }
    // 원문 ROPE:683; CPU 초기화: 저주파수 구간 결과 공간.
    let mut stretched = tensor();
    // 원문 ROPE:683; CPU FP32 Div(inv_freq, factor).
    op::div_scalar(stretched.out(), inv, factor).ok()?;
    // 원문 ROPE:684; CPU 초기화: 1-smooth 저장공간.
    let mut complement = tensor();
    // 원문 ROPE:684; CPU FP32 Sub(1, smooth).
    op::rsub_scalar(complement.out(), smooth.view(), 1.0, 1.0).ok()?;
    // 원문 ROPE:684; CPU 초기화: 첫 곱의 FP32 결과 공간.
    let mut first = tensor();
    // 원문 ROPE:684; CPU FP32 Mul, 나눗셈 앞의 중간 반올림 유지.
    op::mul(first.out(), complement.view(), inv).ok()?;
    // 원문 ROPE:684; CPU 초기화: 첫 항의 FP32 결과 공간.
    let mut first_scaled = tensor();
    // 원문 ROPE:684; CPU FP32 Div; 곱셈 뒤의 나눗셈과 중간 반올림을 유지.
    op::div_scalar(first_scaled.out(), first.view(), factor).ok()?;
    // 원문 ROPE:684; CPU 초기화: 둘째 항의 FP32 결과 공간.
    let mut second = tensor();
    // 원문 ROPE:684; CPU FP32 Mul(smooth, inv_freq).
    op::mul(second.out(), smooth.view(), inv).ok()?;
    // 원문 ROPE:684; CPU 초기화: 전이 구간 결과 공간.
    let mut blend = tensor();
    // 원문 ROPE:684; CPU FP32 Add, 각 곱의 반올림 뒤 합산.
    op::add(blend.out(), first_scaled.view(), second.view(), 1.0).ok()?;
    // 원문 ROPE:682; CPU 초기화: long wavelength 선택 마스크.
    let mut longer = Tensor::empty(code::BOOL8, inv.sizes());
    // 원문 ROPE:666,682; CPU 비교: wavelength > original/low.
    op::gt_scalar(longer.out(), wavelength.view(), original / low).ok()?;
    // 원문 ROPE:681-685; CPU 초기화: 내부 where 결과 공간.
    let mut low_band = tensor();
    // 원문 ROPE:681-685; CPU: stretched 또는 blend 선택.
    op::where_(
        low_band.out(),
        longer.view(),
        stretched.view(),
        blend.view(),
    )
    .ok()?;
    // 원문 ROPE:679; CPU 초기화: short wavelength 선택 마스크.
    let mut shorter = Tensor::empty(code::BOOL8, inv.sizes());
    // 원문 ROPE:667,679; CPU 비교: wavelength < original/high.
    op::lt_scalar(shorter.out(), wavelength.view(), original / high).ok()?;
    // 원문 ROPE:678-687; CPU 초기화: 최종 inv_freq 공간.
    let mut result = tensor();
    // 원문 ROPE:678-687; CPU: inv_freq 또는 내부 where 결과 선택.
    op::where_(result.out(), shorter.view(), inv, low_band.view()).ok()?;
    // 원문 ROPE:687; CPU: 결과 소유권 전달.
    Some(result)
}

/// The `XxxRotaryEmbedding` of every `transformers` decoder: the inverse
/// frequencies `rope_type` computes and their attention scaling.
pub struct RotaryEmbedding {
    inv_freq: Tensor,
    attention_scaling: f64,
}

impl RotaryEmbedding {
    /// The frequencies of a head of `dim` channels.
    pub fn new(dim: usize, rope: &Rope) -> Option<Self> {
        let half = dim / 2;
        let base = rope.theta;
        // 원문 ROPE:779-783.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let width = f64::from(u32::try_from(dim).ok()?);
        // pos_freqs = base ** (torch.arange(0, dim, 2).to(dtype=torch.float)
        // / dim)
        // 원문 ROPE:779-783.
        // CPU 초기화: FP32·정수 텐서 저장공간.
        let mut steps = Tensor::empty(code::I64, &[half]);
        // 원문 ROPE:779-783.
        // CPU 초기화: 아래 op의 주파수 계산. 추론 stage는 완성한 주파수를 읽는다.
        op::arange(steps.out(), 0.0, 2.0).ok()?;
        // 원문 ROPE:779-783.
        // CPU 초기화: FP32·정수 텐서 저장공간.
        let mut exponents = Tensor::empty(code::F32, &[half]);
        // 원문 ROPE:779-783.
        // CPU 초기화: 아래 op의 주파수 계산. 추론 stage는 완성한 주파수를 읽는다.
        op::copy(exponents.out(), steps.view()).ok()?;
        // 원문 ROPE:779-783.
        // CPU 초기화: FP32·정수 텐서 저장공간.
        let mut scaled = Tensor::empty(code::F32, &[half]);
        // 원문 ROPE:779-783.
        // CPU 초기화: 아래 op의 주파수 계산. 추론 stage는 완성한 주파수를 읽는다.
        op::div_scalar(scaled.out(), exponents.view(), width).ok()?;
        // 원문 ROPE:779-783.
        // CPU 초기화: FP32·정수 텐서 저장공간.
        let mut bases = Tensor::empty(code::F32, &[half]);
        // 원문 ROPE:779-783.
        // CPU 초기화: 아래 op의 주파수 계산. 추론 stage는 완성한 주파수를 읽는다.
        op::full(bases.out(), base).ok()?;
        // 원문 ROPE:779-783.
        // CPU 초기화: FP32·정수 텐서 저장공간.
        let mut pos_freqs = Tensor::empty(code::F32, &[half]);
        // 원문 ROPE:779-783.
        // CPU 초기화: 아래 op의 주파수 계산. 추론 stage는 완성한 주파수를 읽는다.
        op::pow(pos_freqs.out(), bases.view(), scaled.view()).ok()?;
        // inv_freq_extrapolation = 1.0 / pos_freqs
        // 원문 ROPE:779-783.
        // CPU 초기화: FP32·정수 텐서 저장공간.
        let mut reciprocal = Tensor::empty(code::F32, &[half]);
        // 원문 ROPE:779-783.
        // CPU 초기화: 아래 op의 주파수 계산. 추론 stage는 완성한 주파수를 읽는다.
        op::reciprocal(reciprocal.out(), pos_freqs.view()).ok()?;
        // 원문 ROPE:779-783.
        // CPU 초기화: FP32·정수 텐서 저장공간.
        let mut extrapolation = Tensor::empty(code::F32, &[half]);
        // 원문 ROPE:779-783.
        // CPU 초기화: 아래 op의 주파수 계산. 추론 stage는 완성한 주파수를 읽는다.
        op::mul_scalar(extrapolation.out(), reciprocal.view(), 1.0).ok()?;
        if let Scaling::Llama3 {
            factor,
            low_freq_factor,
            high_freq_factor,
            original_max_position_embeddings,
        } = rope.scaling
        {
            // 원문 ROPE:664-687; CPU 초기화: 공식 Llama3 주파수 분기와 FP32 연산 순서.
            // 생성된 cache는 forward의 RNGD DMA_W/회전 연산이 읽는다.
            return Some(Self {
                inv_freq: llama3_frequencies(
                    extrapolation.view(),
                    factor,
                    low_freq_factor,
                    high_freq_factor,
                    original_max_position_embeddings,
                )?,
                attention_scaling: 1.0,
            });
        }
        let Scaling::Yarn {
            factor,
            beta_fast,
            beta_slow,
            original_max_position_embeddings,
            truncate,
        } = rope.scaling
        else {
            // 원문 ROPE:779-783.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            return Some(Self {
                inv_freq: extrapolation,
                attention_scaling: 1.0,
            });
        };
        // inv_freq_interpolation = 1.0 / (factor * pos_freqs)
        // 원문 ROPE:783.
        // CPU 초기화: FP32·정수 텐서 저장공간.
        let mut stretched = Tensor::empty(code::F32, &[half]);
        // 원문 ROPE:783.
        // CPU 초기화: 아래 op의 주파수 계산. 추론 stage는 완성한 주파수를 읽는다.
        op::mul_scalar(stretched.out(), pos_freqs.view(), factor).ok()?;
        // 원문 ROPE:783.
        // CPU 초기화: FP32·정수 텐서 저장공간.
        let mut reciprocal = Tensor::empty(code::F32, &[half]);
        // 원문 ROPE:783.
        // CPU 초기화: 아래 op의 주파수 계산. 추론 stage는 완성한 주파수를 읽는다.
        op::reciprocal(reciprocal.out(), stretched.view()).ok()?;
        // 원문 ROPE:783.
        // CPU 초기화: FP32·정수 텐서 저장공간.
        let mut interpolation = Tensor::empty(code::F32, &[half]);
        // 원문 ROPE:783.
        // CPU 초기화: 아래 op의 주파수 계산. 추론 stage는 완성한 주파수를 읽는다.
        op::mul_scalar(interpolation.out(), reciprocal.view(), 1.0).ok()?;
        // low, high = find_correction_range(beta_fast, beta_slow, dim, base,
        // original_max_position_embeddings, truncate)
        let correction = |rotations: f64| {
            (width
                // 원문 ROPE:786-788.
                // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
                * ln64(
                    original_max_position_embeddings
                        / (rotations * 2.0 * core::f64::consts::PI),
                ))
                // 원문 ROPE:786-788.
                // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
                / (2.0 * ln64(base))
        };
        // 원문 ROPE:786-788.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let (mut low, mut high) =
            // 원문 ROPE:786-788.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            (correction(beta_fast), correction(beta_slow));
        if truncate {
            // 원문 ROPE:786-788.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            low = core::f64::math::floor(low);
            // 원문 ROPE:786-788.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            high = core::f64::math::ceil(high);
        }
        // 원문 ROPE:786-788.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let low = low.max(0.0);
        // 원문 ROPE:786-788.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let mut high = high.min(width - 1.0);
        // linear_ramp_factor(low, high, dim // 2)
        if low == high {
            high += RAMP_FLOOR;
        }
        // 원문 ROPE:790-792.
        // CPU 초기화: FP32·정수 텐서 저장공간.
        let mut positions = Tensor::empty(code::F32, &[half]);
        // 원문 ROPE:790-792.
        // CPU 초기화: 아래 op의 주파수 계산. 추론 stage는 완성한 주파수를 읽는다.
        op::arange(positions.out(), 0.0, 1.0).ok()?;
        // 원문 ROPE:790-792.
        // CPU 초기화: FP32·정수 텐서 저장공간.
        let mut shifted = Tensor::empty(code::F32, &[half]);
        // 원문 ROPE:790-792.
        // CPU 초기화: 아래 op의 주파수 계산. 추론 stage는 완성한 주파수를 읽는다.
        op::sub_scalar(shifted.out(), positions.view(), low, 1.0).ok()?;
        // 원문 ROPE:790-792.
        // CPU 초기화: FP32·정수 텐서 저장공간.
        let mut linear = Tensor::empty(code::F32, &[half]);
        // 원문 ROPE:790-792.
        // CPU 초기화: 아래 op의 주파수 계산. 추론 stage는 완성한 주파수를 읽는다.
        op::div_scalar(linear.out(), shifted.view(), high - low).ok()?;
        // 원문 ROPE:790-792.
        // CPU 초기화: FP32·정수 텐서 저장공간.
        let mut ramp = Tensor::empty(code::F32, &[half]);
        // 원문 ROPE:790-792.
        // CPU 초기화: 아래 op의 주파수 계산. 추론 stage는 완성한 주파수를 읽는다.
        op::clamp(ramp.out(), linear.view(), Some(0.0), Some(1.0)).ok()?;
        // inv_freq_extrapolation_factor = 1 - ramp
        // 원문 ROPE:790-792.
        // CPU 초기화: FP32·정수 텐서 저장공간.
        let mut extrapolation_factor = Tensor::empty(code::F32, &[half]);
        // 원문 ROPE:790-792.
        // CPU 초기화: 아래 op의 주파수 계산. 추론 stage는 완성한 주파수를 읽는다.
        op::rsub_scalar(extrapolation_factor.out(), ramp.view(), 1.0, 1.0)
            // 원문 ROPE:790-792.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            .ok()?;
        // inv_freq = interpolation * (1 - extrapolation_factor) +
        // extrapolation * extrapolation_factor
        // 원문 ROPE:793-796.
        // CPU 초기화: FP32·정수 텐서 저장공간.
        let mut complement = Tensor::empty(code::F32, &[half]);
        // 원문 ROPE:793-796.
        // CPU 초기화: 아래 op의 주파수 계산. 추론 stage는 완성한 주파수를 읽는다.
        op::rsub_scalar(
            // 원문 ROPE:793-796.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            complement.out(),
            // 원문 ROPE:793-796.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            extrapolation_factor.view(),
            1.0,
            1.0,
        )
        // 원문 ROPE:793-796.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        .ok()?;
        // 원문 ROPE:793-796.
        // CPU 초기화: FP32·정수 텐서 저장공간.
        let mut first = Tensor::empty(code::F32, &[half]);
        // 원문 ROPE:793-796.
        // CPU 초기화: 아래 op의 주파수 계산. 추론 stage는 완성한 주파수를 읽는다.
        op::mul(first.out(), interpolation.view(), complement.view()).ok()?;
        // 원문 ROPE:793-796.
        // CPU 초기화: FP32·정수 텐서 저장공간.
        let mut second = Tensor::empty(code::F32, &[half]);
        // 원문 ROPE:793-796.
        // CPU 초기화: 아래 op의 주파수 계산. 추론 stage는 완성한 주파수를 읽는다.
        op::mul(
            // 원문 ROPE:793-796.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            second.out(),
            // 원문 ROPE:793-796.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            extrapolation.view(),
            // 원문 ROPE:793-796.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            extrapolation_factor.view(),
        )
        // 원문 ROPE:793-796.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        .ok()?;
        // 원문 ROPE:793-796.
        // CPU 초기화: FP32·정수 텐서 저장공간.
        let mut inv_freq = Tensor::empty(code::F32, &[half]);
        // 원문 ROPE:793-796.
        // CPU 초기화: 두 주파수 항의 FP32 합. 추론 stage는 완성한 주파수를 읽는다.
        op::add(inv_freq.out(), first.view(), second.view(), 1.0).ok()?;
        // attention_factor = get_mscale(factor) = 0.1 * log(factor) + 1.0
        let attention_scaling = if factor <= 1.0 {
            1.0
        } else {
            // 원문 ROPE:829.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            YARN_MSCALE * ln64(factor) + 1.0
        };
        // 원문 ROPE:829.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(Self {
            inv_freq,
            attention_scaling,
        })
    }

    /// The official initialization cache, shared by all layers with this RoPE.
    pub fn matrix_cache(&self, positions: usize) -> Option<Tensor> {
        // 원문 ROPE:298; CPU 초기화: 모든 위치의 정수 저장공간.
        let mut indices = Tensor::empty(code::I64, &[positions]);
        // 원문 ROPE:298; CPU Arange. 추론 단계의 가속 명령은 cache gather와 회전 bmm.
        op::arange(indices.out(), 0.0, 1.0).ok()?;
        // 원문 ROPE:300-307; CPU 초기화: FP32 주파수·sin/cos 후 BF16 cache 값.
        let (cos, sin) = self.forward(indices.view().unsqueeze(0))?;
        // 원문 ROPE:266; CPU 초기화: -sin의 BF16 저장공간.
        let mut negative = Tensor::empty(code::BF16, sin.sizes());
        // 원문 ROPE:266; CPU 부호 반전, cache 저장 형식의 BF16 값 유지.
        op::mul_scalar(negative.out(), sin.view(), -1.0).ok()?;
        // 원문 ROPE:266-267; CPU View: [1,position,pair]에서 선두 축 제거.
        let c = cos.view().select(0, 0).unsqueeze(2);
        // 원문 ROPE:266-267; CPU View: +sin 열의 주소·stride.
        let s = sin.view().select(0, 0).unsqueeze(2);
        // 원문 ROPE:266-267; CPU View: -sin 열의 주소·stride.
        let n = negative.view().select(0, 0).unsqueeze(2);
        // 원문 ROPE:266-267; CPU 초기화: 행 우선 [cos,-sin,sin,cos] 공간.
        let mut cache =
            Tensor::empty(code::BF16, &[positions, c.extents[1], 4]);
        // 원문 ROPE:266; CPU 복사. NPU forward는 이 cache의 같은 BF16 원소를 읽는다.
        op::cat(cache.out(), &[c, n, s, c], 2).ok()?;
        // 원문 ROPE:267; CPU View: [position,pair,2,2], 저장공간 소유권 유지.
        Some(cache.reshaped(&[positions, c.extents[1], 2, 2]))
    }

    /// The cosine and sine of every position of `position_ids` (`[1,
    /// positions]`), `[1, positions, dim / 2]` each.
    pub fn forward(&self, position_ids: View) -> Option<(Tensor, Tensor)> {
        // 원문 ROPE:298-299; 요청 위치의 FP32 외적을 계산하는 Rust 어댑터.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let half = self.inv_freq.sizes()[0];
        let positions = position_ids.extents[1];
        // inv_freq[None, :, None].float().expand(position_ids.shape[0], -1, 1)
        // 원문 ROPE:298-299; 요청 위치의 FP32 외적을 계산하는 Rust 어댑터.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let inv_freq_expanded = self.inv_freq.view().view(&[1, half, 1]);
        // position_ids[:, None, :].float()
        let mut position_ids_expanded =
            // 원문 ROPE:298-299; 요청 위치의 FP32 외적을 계산하는 Rust 어댑터.
            // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
            Tensor::empty(code::F32, &[1, 1, positions]);
        // 원문 ROPE:298-299; 요청 위치의 FP32 외적을 계산하는 Rust 어댑터.
        // RNGD: 복사 DMA_W/WAIT; 형 변환 EXEC(0x2b) fetch/commit.
        op::copy(position_ids_expanded.out(), position_ids.unsqueeze(1))
            // 원문 ROPE:298-299; 요청 위치의 FP32 외적을 계산하는 Rust 어댑터.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            .ok()?;
        // freqs = (inv_freq_expanded.float() @
        // position_ids_expanded.float()).transpose(1, 2)
        // 원문 ROPE:298-299; 요청 위치의 FP32 외적을 계산하는 Rust 어댑터.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut product = Tensor::empty(code::F32, &[1, half, positions]);
        // 원문 ROPE:298-299; 요청 위치의 FP32 외적을 계산하는 Rust 어댑터.
        // RNGD 후보: FP32 외적의 형상·자료형 조건에 따라 벡터/DPE로 전개 (lower/rngd/dpe.rs).
        op::matmul(
            // 원문 ROPE:298-299; 요청 위치의 FP32 외적을 계산하는 Rust 어댑터.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            product.out(),
            inv_freq_expanded,
            // 원문 ROPE:298-299; 요청 위치의 FP32 외적을 계산하는 Rust 어댑터.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            position_ids_expanded.view(),
        )
        // 원문 ROPE:298-299; 요청 위치의 FP32 외적을 계산하는 Rust 어댑터.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        .ok()?;
        // 원문 ROPE:298-299; 요청 위치의 FP32 외적을 계산하는 Rust 어댑터.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let emb = product.view().transpose(1, 2);
        let shape = [1, positions, half];
        // cos = emb.cos() * self.attention_scaling; sin = emb.sin() *
        // self.attention_scaling
        // 원문 ROPE:301; 요청 위치만 계산하는 Rust 어댑터.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut cosine = Tensor::empty(code::F32, &shape);
        // 원문 ROPE:301; 요청 위치만 계산하는 Rust 어댑터.
        // RNGD: LOADSFR→EXEC(0x2b), 각도 축소→FPU_COS→WAIT
        op::cos(cosine.out(), emb).ok()?;
        // 원문 ROPE:305; 요청 위치만 계산하는 Rust 어댑터.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut cos = Tensor::empty(code::F32, &shape);
        // 원문 ROPE:305; 요청 위치만 계산하는 Rust 어댑터.
        // RNGD: LOADSFR→EXEC(0x2b), Mul0/stream FMA(MulF)→WAIT
        op::mul_scalar(cos.out(), cosine.view(), self.attention_scaling)
            // 원문 ROPE:305; 요청 위치만 계산하는 Rust 어댑터.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            .ok()?;
        // 원문 ROPE:302; 요청 위치만 계산하는 Rust 어댑터.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut sine = Tensor::empty(code::F32, &shape);
        // 원문 ROPE:302; 요청 위치만 계산하는 Rust 어댑터.
        // RNGD: LOADSFR→EXEC(0x2b), 각도 축소→FPU_SIN→WAIT
        op::sin(sine.out(), emb).ok()?;
        // 원문 ROPE:306; 요청 위치만 계산하는 Rust 어댑터.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut sin = Tensor::empty(code::F32, &shape);
        // 원문 ROPE:306; 요청 위치만 계산하는 Rust 어댑터.
        // RNGD: LOADSFR→EXEC(0x2b), Mul0/stream FMA(MulF)→WAIT
        op::mul_scalar(sin.out(), sine.view(), self.attention_scaling).ok()?;
        // cos.to(x.dtype), sin.to(x.dtype)
        // 원문 ROPE:308; core/layers/rotary_embedding.py:87-93; 요청 위치만 계산하는 Rust 어댑터.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut cos_narrow = Tensor::empty(code::BF16, &shape);
        // 원문 ROPE:308; core/layers/rotary_embedding.py:87-93; 요청 위치만 계산하는 Rust 어댑터.
        // RNGD: 복사 DMA_W/WAIT; 형 변환 EXEC(0x2b) fetch/commit.
        op::copy(cos_narrow.out(), cos.view()).ok()?;
        // 원문 ROPE:308; core/layers/rotary_embedding.py:87-93; 요청 위치만 계산하는 Rust 어댑터.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut sin_narrow = Tensor::empty(code::BF16, &shape);
        // 원문 ROPE:308; core/layers/rotary_embedding.py:87-93; 요청 위치만 계산하는 Rust 어댑터.
        // RNGD: 복사 DMA_W/WAIT; 형 변환 EXEC(0x2b) fetch/commit.
        op::copy(sin_narrow.out(), sin.view()).ok()?;
        // 원문 ROPE:308; core/layers/rotary_embedding.py:87-93; 요청 위치만 계산하는 Rust 어댑터.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some((cos_narrow, sin_narrow))
    }
}

/// Furiosa's exported rotary-matrix path for generated YaRN positions.
/// The matrix and input use BF16; the two products accumulate before the BF16
/// store.
pub fn apply_rotary_emb(x: View, cos: View, sin: View) -> Option<Tensor> {
    // 원문 ROPE:300-310의 요청 위치 cos/sin; 행렬 배치는 ROPE:266-267.
    // CPU: [batch, position, pair] 크기를 읽어 2×2 행렬 저장공간 구성.
    let [batch, positions, pairs] =
        [cos.extents[0], cos.extents[1], cos.extents[2]];
    // 원문 ROPE:266-267의 -sin. CPU: BF16 출력 저장공간 구성.
    // RNGD의 실제 수치 명령은 아래 mul_scalar가 결정한다.
    let mut negative = Tensor::empty(code::BF16, sin.sizes());
    // 원문 ROPE:266-267의 -sin; 같은 BF16 부호 반전 식.
    // RNGD stage: LOADSFR→EXEC(0x2b, Mul0(-1))→WAIT.
    op::mul_scalar(negative.out(), sin, -1.0).ok()?;
    // 원문 ROPE:266-267의 첫째 행 [cos, -sin].
    // CPU: 형상·저장공간 구성; RNGD stage: 다음 cat의 DMA_W→WAIT.
    let mut first = Tensor::empty(code::BF16, &[batch, positions, pairs, 2]);
    // 원문 ROPE:266-267의 첫째 행 [cos, -sin].
    // RNGD stage: DMA_W→WAIT로 두 열을 복사; unsqueeze/out은 CPU View 어댑터.
    op::cat(
        first.out(),
        &[cos.unsqueeze(3), negative.view().unsqueeze(3)],
        3,
    )
    .ok()?;
    // 원문 ROPE:266-267의 둘째 행 [sin, cos].
    // CPU: 형상·저장공간 구성; RNGD stage: 다음 cat의 DMA_W→WAIT.
    let mut second = Tensor::empty(code::BF16, &[batch, positions, pairs, 2]);
    // 원문 ROPE:266-267의 둘째 행 [sin, cos].
    // RNGD stage: DMA_W→WAIT로 두 열을 복사; unsqueeze/out은 CPU View 어댑터.
    op::cat(second.out(), &[sin.unsqueeze(3), cos.unsqueeze(3)], 3).ok()?;
    // 원문 ROPE:266-267의 [position, pair, 2, 2] 행렬.
    // CPU: 요청 batch 축을 유지한 저장공간 구성.
    let mut matrices =
        Tensor::empty(code::BF16, &[batch, positions, pairs, 2, 2]);
    // 원문 ROPE:266-267의 행 결합.
    // RNGD stage: DMA_W→WAIT; View 호출은 CPU에서 shape/stride만 구성.
    op::cat(
        matrices.out(),
        &[first.view().unsqueeze(3), second.view().unsqueeze(3)],
        3,
    )
    .ok()?;
    // 원문 ROPE:200-209의 bmm 내보내기 분기. rotary.rs가 같은 두 항 누산과 BF16 저장 경계를 구현. RNGD stage: K=2 BF16은 EXEC(0x2b)의 FP32 Mul0/Add 후 BF16 commit.
    let rotated = crate::rotary::apply_rotary_emb(
        x.transpose(1, 2),
        matrices.view(),
        false,
    )?;
    // 원문 ROPE:235-238의 결과 배치; [batch, head, position, width]는 Rust KV 어댑터. CPU: 출력 저장공간과 stride를 구성.
    let mut out = Tensor::empty(code::BF16, x.sizes());
    // 원문 ROPE:235-238의 contiguous 결과를 Rust KV 축 순서로 전송.
    // RNGD stage: DMA_W→WAIT; 같은 BF16 자료형의 순열 복사.
    op::copy(out.out(), rotated.view().transpose(1, 2)).ok()?;
    // 원문 ROPE:240의 반환값을 Rust 소유권으로 전달.
    // CPU: 결과 소유권 반환.
    Some(out)
}

/// `repeat_kv`: every key and value head of `[batch, heads, positions,
/// head_dim]` `groups` times, materialised as `[batch, heads * groups,
/// positions, head_dim]`.
pub fn repeat_kv(hidden_states: View, groups: usize) -> Option<Tensor> {
    let [batch, heads, positions, width] = [
        hidden_states.extents[0],
        hidden_states.extents[1],
        hidden_states.extents[2],
        hidden_states.extents[3],
    ];
    let grouped = [batch, heads, groups, positions, width];
    // 원문 core/attention/ops/utils.py:47-48; GQA head 반복.
    // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
    let mut out = Tensor::empty(code::BF16, &grouped);
    // 원문 core/attention/ops/utils.py:47-48; GQA head 반복.
    // RNGD: 복사 DMA_W/WAIT; 형 변환 EXEC(0x2b) fetch/commit.
    op::copy(out.out(), hidden_states.unsqueeze(2).expand(&grouped)).ok()?;
    // 원문 core/attention/ops/utils.py:47-48; GQA head 반복.
    // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
    Some(out.reshaped(&[batch, heads * groups, positions, width]))
}

/// The static key and value cache of one layer: `[1, key_value_heads,
/// capacity, head_dim]` each.
pub struct Cache {
    /// The keys.
    pub keys: Tensor,
    /// The values.
    pub values: Tensor,
}

impl Cache {
    /// Zeroed keys and values of `key_value_heads` heads of `head_dim`
    /// channels over `capacity` positions.
    pub fn new(
        key_value_heads: usize,
        capacity: usize,
        head_dim: usize,
    ) -> Option<Self> {
        let shape = [1, key_value_heads, capacity, head_dim];
        // 원문 BACKEND:180-217; 연속 KV 저장소 초기화는 Rust 어댑터.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(Self {
            // 원문 BACKEND:180-217; 연속 KV 저장소 초기화는 Rust 어댑터.
            // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
            keys: zeros(&shape)?,
            // 원문 BACKEND:180-217; 연속 KV 저장소 초기화는 Rust 어댑터.
            // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
            values: zeros(&shape)?,
        })
    }

    /// `past_key_values.update(key_states, value_states, layer_idx)`: writes
    /// the step's keys and values at `cache_position` and answers every
    /// position up to `end`.
    pub fn update(
        &mut self,
        key_states: View,
        value_states: View,
        cache_position: View,
        end: usize,
    ) -> Option<(View, View)> {
        // 원문 BACKEND:209-218,335-354; 페이지 KV→연속 KV 주소 어댑터.
        // RNGD: DMA_W→WAIT 전송·간접 선택. Fill·Arange는 상수 staging.
        op::index_copy(self.keys.out(), 2, cache_position, key_states).ok()?;
        // 원문 BACKEND:209-218,335-354; 페이지 KV→연속 KV 주소 어댑터.
        // RNGD: DMA_W→WAIT 전송·간접 선택. Fill·Arange는 상수 staging.
        op::index_copy(self.values.out(), 2, cache_position, value_states)
            // 원문 BACKEND:209-218,335-354; 페이지 KV→연속 KV 주소 어댑터.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            .ok()?;
        // 원문 BACKEND:209-218,335-354; 페이지 KV→연속 KV 주소 어댑터.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some((
            // 원문 BACKEND:209-218,335-354; 페이지 KV→연속 KV 주소 어댑터.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            self.keys.view().slice(2, 0, end, 1),
            // 원문 BACKEND:209-218,335-354; 페이지 KV→연속 KV 주소 어댑터.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            self.values.view().slice(2, 0, end, 1),
        ))
    }
}

/// The cache positions of one step, `past..past + tokens`.
pub fn cache_position(past: usize, tokens: usize) -> Option<Tensor> {
    // 원문 Q2:566-591; 위치 배열 생성은 Rust 입력 어댑터.
    // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
    let mut position = Tensor::empty(code::I64, &[tokens]);
    // 원문 Q2:566-591; 위치 배열 생성은 Rust 입력 어댑터.
    // RNGD: DMA_W→WAIT 전송·간접 선택. Fill·Arange는 상수 staging.
    op::arange(position.out(), f64::from(u32::try_from(past).ok()?), 1.0)
        // 원문 Q2:566-591; 위치 배열 생성은 Rust 입력 어댑터.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        .ok()?;
    // 원문 Q2:566-591; 위치 배열 생성은 Rust 입력 어댑터.
    // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
    Some(position)
}

/// The additive attention mask of one step, `[1, 1, positions, end]`: zero
/// where key `k` is visible to query `q` (`k <= q`, and `k > q - window`
/// for a sliding window), the smallest bfloat16 elsewhere.
pub fn attention_mask(
    cache_position: View,
    end: usize,
    window: Option<usize>,
) -> Option<Tensor> {
    let positions = cache_position.extents[0];
    // 원문 MASK:193-209; query 위치 오프셋은 Rust 연속 KV 어댑터.
    // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
    let mut kv_idx = Tensor::empty(code::I64, &[end]);
    // 원문 MASK:193-209; query 위치 오프셋은 Rust 연속 KV 어댑터.
    // RNGD: DMA_W→WAIT 전송·간접 선택. Fill·Arange는 상수 staging.
    op::arange(kv_idx.out(), 0.0, 1.0).ok()?;
    // 원문 MASK:193-209; query 위치 오프셋은 Rust 연속 KV 어댑터.
    // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
    let q_idx = cache_position.unsqueeze(1);
    // 원문 MASK:193-209; query 위치 오프셋은 Rust 연속 KV 어댑터.
    // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
    let kv = kv_idx.view().unsqueeze(0);
    // 원문 MASK:193-209; query 위치 오프셋은 Rust 연속 KV 어댑터.
    // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
    let mut allowed = Tensor::empty(code::BOOL8, &[positions, end]);
    // 원문 MASK:193-209; query 위치 오프셋은 Rust 연속 KV 어댑터.
    // RNGD: LOADSFR→EXEC(0x2b), Branch(compare)→WAIT
    op::le(allowed.out(), kv, q_idx).ok()?;
    // 원문 MASK:193-209; query 위치 오프셋은 Rust 연속 KV 어댑터.
    // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
    if let Some(window) = window {
        // 원문 MASK:193-209; query 위치 오프셋은 Rust 연속 KV 어댑터.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut floor = Tensor::empty(code::I64, &[positions, 1]);
        // 원문 MASK:193-209; query 위치 오프셋은 Rust 연속 KV 어댑터.
        // RNGD 후보: I64 두 32-bit 절반의 정수 뺄셈·borrow 처리; FP FMA 경로와 구분.
        op::sub_scalar(
            // 원문 MASK:193-209; query 위치 오프셋은 Rust 연속 KV 어댑터.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            floor.out(),
            q_idx,
            // 원문 MASK:203-209.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            f64::from(u32::try_from(window).ok()?),
            1.0,
        )
        // 원문 MASK:194-195,203-209; sliding/causal mask 구성.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        .ok()?;
        // 원문 MASK:194-195,203-209; sliding/causal mask 구성.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut recent = Tensor::empty(code::BOOL8, &[positions, end]);
        // 원문 MASK:194-195,203-209; sliding/causal mask 구성.
        // RNGD: LOADSFR→EXEC(0x2b), Branch(compare)→WAIT
        op::gt(recent.out(), kv, floor.view()).ok()?;
        // 원문 MASK:194-195,203-209; sliding/causal mask 구성.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut both = Tensor::empty(code::BOOL8, &[positions, end]);
        // 원문 MASK:194-195,203-209; sliding/causal mask 구성.
        // RNGD: LOADSFR→EXEC(0x2b), And→WAIT
        op::bitwise_and(both.out(), allowed.view(), recent.view()).ok()?;
        allowed = both;
    }
    // 원문 MASK:194-195,203-209; sliding/causal mask 구성.
    // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
    let mut mask = Tensor::empty(code::BF16, &[1, 1, positions, end]);
    // 원문 MASK:194-195,203-209; sliding/causal mask 구성.
    // RNGD: LOADSFR→EXEC(0x2b), Branch(select)→WAIT
    op::where_scalars(
        // 원문 MASK:194-195,203-209; sliding/causal mask 구성.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        mask.out(),
        // 원문 MASK:194-195,203-209; sliding/causal mask 구성.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        allowed.view().view(&[1, 1, positions, end]),
        0.0,
        MASKED,
    )
    // 원문 MASK:194-195,203-209; sliding/causal mask 구성.
    // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
    .ok()?;
    // 원문 MASK:194-195,203-209; sliding/causal mask 구성.
    // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
    Some(mask)
}
