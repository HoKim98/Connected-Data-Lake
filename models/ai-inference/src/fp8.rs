//! 원문: Furiosa NPU 패치본 SDK 2026.3.0의 site-packages/furiosa/models/.
//! 인용한 Python 21개 파일은 설치된 SDK 2026.4.0b7과 바이트 단위로 일치한다.
//! 아래 좌표는 Python 연산 또는 그 연산의 Rust 저장공간·형상 어댑터를 가리킨다.
//! FP8 = core/quantization/kernels/rngd/fp8_linear.py.
//! LINEAR = core/operators/linear.py.
//! 호출 위 첫 주석 줄은 원문 좌표와 그 Rust 호출이 옮긴 원문 문장이다. 둘째
//! 줄은 실행 장치와 가속기 명령이다. RNGD 줄은 그 호출의 row를 담은 stage
//! step의 프로그램(gateway log의 `stage-*: schedule cluster N step M <프로그램>
//! <row>`, contrib/polytime-machine-npu/src/compiler/lower/rngd)과 그 TUC
//! 명령이다: dpe gemm = DMA_W → Main·TRF LOADSFR → EXEC TRF 0x21000141 →
//! EXEC DPE 0x20000027·0x2000002f → WAIT. vector-maps = 행마다 Main image와
//! EXEC 0x2000002b. vector-reduce = VRU 행 축약 EXEC 0x2000020b와 0x2000002b.
//! EXEC 단어는 Main0(0x2000xxxx)로 적고, stage는 EXEC마다 Main0과
//! Main1(0x2001xxxx)을 번갈아 쓴다.
//! CPU 줄은 wasm-direct 호스트의 값·분기·메타데이터다. FP8 경로(Dynamic)의 행은
//! Meta-Llama-3.1-8B-Instruct-FP8-dynamic의 runner
//! plan(benchmarks/serving-notes-plans-*)에서 LlamaForCausalLM::forward stage
//! 안의 RNGD 행으로 돈다: vector map은 E4M3·E5M2 lane(fetch 변환 6·7, VRU cast
//! 4·5, 8 byte commit)을 싣고, E4M3→FP32 Convert는 정확한 확장이라 읽는 행에
//! 접히며, 한 원소 축의 Reduce는 그 입력의 Convert가
//! 된다(lower/rngd/replay.rs). DPE는 E4M3 factor를 vector unit이 쓴 BF16 행으로
//! 받는다(lower/rngd/dpe.rs). 공식 FP8
//! task(Meta-Llama-3.1-8B-Instruct-FP8-dynamic FXB fc43f6a779)는 Main0·Main1
//! image와 EXEC mask 0x23·0x33·0x3f를 쓰고, 그 명령 구성과 stage 구성의 대조는
//! model.rs 머리말의 "기능 동일" 정의를 따른다.

//! Furiosa `rngd_fp8_dq_linear`, preserving its FP32 block products,
//! activation and weight scales, reduction and final BF16 cast.

use wasm_direct_core::math::dense::{Operand, consts::Code};

use crate::{
    layer::{Linear as Dense, parameter},
    model::Tensors,
    tensor::{self, Layout, Tensor},
};

/// Dense BF16 or Furiosa dynamic FP8 projection, selected by its weights.
pub enum Linear {
    /// An unquantized projection.
    // LINEAR:134 return F.linear(x, weight, bias)
    // CPU: dense BF16 projection의 값.
    Dense(Dense),
    /// FP8 E4M3 weights and their block scales.
    Dynamic { weight: Operand, scale: Operand },
}

impl Linear {
    /// Binds the parameters of a dense or dynamic FP8 reference layer.
    pub fn new(tensors: &Tensors, name: &str, bias: bool) -> Option<Self> {
        // FP8:102 q_weight: torch.Tensor (D_out, D_in)
        // CPU: Operand 바인딩. NPU 명령은 forward에서 생성.
        let weight = parameter(tensors, &alloc::format!("{name}.weight"))?;
        if weight.encoding != Code::F8e4m3 {
            // FP8:128 if q_weight.dtype != FP8_DTYPE:
            // CPU: dense BF16 projection으로 바인딩.
            return Dense::new(tensors, name, bias).map(Self::Dense);
        }
        if bias {
            return None;
        }
        // FP8:103 scale_inv: torch.Tensor (N_out, N_in)
        // CPU: Operand 바인딩. NPU 명령은 forward에서 생성.
        let scale = parameter(tensors, &alloc::format!("{name}.weight_scale"))?;
        if weight.rank != 2
            || scale.rank != 2
            || scale.extents[0] == 0
            || scale.extents[1] == 0
            || weight.extents[0] % scale.extents[0] != 0
            || weight.extents[1] % scale.extents[1] != 0
        {
            return None;
        }
        // FP8:100 def rngd_fp8_dq_linear(input, q_weight, scale_inv, …)
        // CPU: 모듈 값 구성.
        Some(Self::Dynamic { weight, scale })
    }

    /// `LinearLayer.compute`, with one operator per reference operation.
    pub fn forward(&self, input: Operand) -> Option<Tensor> {
        let Self::Dynamic { weight, scale } = self else {
            // FP8:128 q_weight.dtype != FP8_DTYPE 분기
            // CPU: 값·분기.
            let Self::Dense(dense) = self else {
                return None;
            };
            // LINEAR:134 return F.linear(x, weight, bias)
            // RNGD dpe gemm(layer.rs Linear::forward의 주석).
            return dense.forward(input);
        };
        // FP8:176 orig_shape[:-1] + (D_out,)
        // CPU: 형상 vector.
        let mut output_shape = input.sizes().to_vec();
        // FP8:176 orig_shape[:-1] + (D_out,)
        // CPU: 마지막 extent.
        *output_shape.last_mut()? = weight.extents[0];
        // FP8:173 output = output.to(orig_dtype)
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut output = Tensor::empty(Code::Bf16, &output_shape);
        // FP8:29-173 동적 E4M3 양자화, FP8 bmm, 두 scale 곱, 블록 합, BF16
        // RNGD vector 양자화(Abs·Max·Div·E4M3), FP8 DPE(0x3f), Mul·합(0x2b)
        tensor::linear_fp8(output.out(), input, *weight, *scale).ok()?;
        // FP8:176 return output.view(…)
        // CPU: 결과 소유권 반환.
        Some(output)
    }
}
