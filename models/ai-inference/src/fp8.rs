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

use wasm_direct_core::math::{
    kernel::{code, fold},
    op::{self, Tensor, View},
};

use crate::{
    layer::{Linear as Dense, parameter},
    model::Tensors,
};

/// Dense BF16 or Furiosa dynamic FP8 projection, selected by its weights.
pub enum Linear {
    /// An unquantized projection.
    // LINEAR:134 return F.linear(x, weight, bias)
    // CPU: dense BF16 projection의 값.
    Dense(Dense),
    /// FP8 E4M3 weights and their block scales.
    Dynamic { weight: View, scale: View },
}

impl Linear {
    /// Binds the parameters of a dense or dynamic FP8 reference layer.
    pub fn new(tensors: &Tensors, name: &str, bias: bool) -> Option<Self> {
        // FP8:102 q_weight: torch.Tensor (D_out, D_in)
        // CPU: View 바인딩. NPU 명령은 forward에서 생성.
        let weight = parameter(tensors, &alloc::format!("{name}.weight"))?;
        if weight.encoding != code::F8E4M3 {
            // FP8:128 if q_weight.dtype != FP8_DTYPE:
            // CPU: dense BF16 projection으로 바인딩.
            return Dense::new(tensors, name, bias).map(Self::Dense);
        }
        if bias {
            return None;
        }
        // FP8:103 scale_inv: torch.Tensor (N_out, N_in)
        // CPU: View 바인딩. NPU 명령은 forward에서 생성.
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
    pub fn forward(&self, input: View) -> Option<Tensor> {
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
        // FP8:143 D_out, D_in = q_weight.shape
        // CPU: 형상 정수.
        let (d_out, d_in) = (weight.extents[0], weight.extents[1]);
        // FP8:144 N_out, N_in = scale_inv.shape
        // CPU: 형상 정수.
        let (n_out, n_in) = (scale.extents[0], scale.extents[1]);
        // FP8:145-146 B_in = D_in // N_in; B_out = D_out // N_out
        // CPU: 형상 정수.
        let (b_out, b_in) = (d_out / n_out, d_in / n_in);
        // FP8:140 input = input.view(-1, orig_shape[-1])
        // CPU: 형상 비교.
        if input.sizes().last().copied()? != d_in {
            return None;
        }
        // FP8:142 T = input.shape[0]
        // CPU: 형상 정수.
        let tokens = input.sizes()[..input.rank - 1].iter().product();
        let shape = [tokens, n_in, b_in];
        // FP8:29 act = activation.view(…).to(torch.float32)
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut act = Tensor::empty(code::F32, &shape);
        // FP8:29 act = activation.view(*batch_dims, …).to(torch.float32)
        // RNGD vector chain Convert BF16→FP32(0x2b), 두 cluster가 같이.
        op::copy(act.out(), input.view(&shape)).ok()?;
        // FP8:30 act.abs()
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut absolute = Tensor::empty(code::F32, &shape);
        // FP8:30 act.abs()
        // RNGD vector chain abs(MapUnary, 0x2b). 공식 VRU 0x1543 abs-max(31)
        op::abs(absolute.out(), act.view()).ok()?;
        // FP8:30 act.abs().max(dim=-1, keepdim=True).values
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut maximum = Tensor::empty(code::F32, &[tokens, n_in, 1]);
        // FP8:30 act.abs().max(dim=-1, keepdim=True).values
        // RNGD vector-reduce 행 max. 공식은 같은 Main(31)의 abs-max 축약
        op::amax(maximum.out(), absolute.view(), &[2], true).ok()?;
        // FP8:30 … / fp8_max
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut divided = Tensor::empty(code::F32, maximum.sizes());
        // FP8:30 … .values / fp8_max
        // RNGD vector-maps ÷448(MapBinary, 0x2b). 공식 FPU 1/x Main(64)
        op::div_scalar(divided.out(), maximum.view(), 448.0).ok()?;
        // FP8:30 scale_inv = … / fp8_max + 1e-6
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut act_scale = Tensor::empty(code::F32, maximum.sizes());
        // FP8:30 scale_inv = … / fp8_max + 1e-6
        // RNGD vector-maps +1e-6(MapBinary, 0x2b). 공식 FPU 1/x Main(64)
        op::add_scalar(act_scale.out(), divided.view(), 1e-6, 1.0).ok()?;
        // FP8:31 act / scale_inv
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut quotient = Tensor::empty(code::F32, &shape);
        // FP8:31 q_act = (act / scale_inv)
        // RNGD vector chain ÷ scale(MapBinary, 0x2b). 공식 cast Main(64)
        op::div(quotient.out(), act.view(), act_scale.view()).ok()?;
        // FP8:31 q_act = (act / scale_inv).to(FP8_DTYPE)
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut quantized = Tensor::empty(code::F8E4M3, &shape);
        // FP8:31 q_act = (act / scale_inv).to(FP8_DTYPE)
        // RNGD vector chain Convert FP32→E4M3(VRU cast 4). 공식 cast 0x14(64)
        op::copy(quantized.out(), quotient.view()).ok()?;
        // FP8:53 q_act.to(torch.float32)
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut q_act = Tensor::empty(code::F32, &shape);
        // FP8:53 q_act.to(torch.float32)
        // RNGD: 정확한 E4M3 확장이라 읽는 gemm에 접혀 행 0개.
        op::copy(q_act.out(), quantized.view()).ok()?;
        // FP8:54 q_weight.to(torch.float32)
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut q_weight = Tensor::empty(code::F32, weight.sizes());
        // FP8:54 q_weight.to(torch.float32)
        // RNGD: 정확한 E4M3 확장이라 읽는 gemm에 접혀 행 0개.
        op::copy(q_weight.out(), *weight).ok()?;
        // FP8:158 q_partial = _fp8_blockwise_matmul(q_act, q_w)
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut product = Tensor::empty(code::F32, &[n_in, tokens, d_out]);
        // FP8:52-55 torch.ops.aten.bmm(q_act.to(f32), q_weight.to(f32))
        // RNGD dpe gemm route 11(0x2f), E4M3는 BF16 행으로. 공식 FP8 0x3f
        op::bmm(
            // FP8:158 q_partial [N_in, T, D_out]
            // CPU: 출력 View.
            product.out(),
            // FP8:154 q_act = q_act.permute(1, 0, 2)
            // CPU: View 메타데이터.
            q_act.view().transpose(0, 1),
            q_weight
                // FP8:155 q_weight.view(D_out, N_in, B_in).permute(1, 2, 0)
                // CPU: View 메타데이터.
                .view()
                // FP8:155 q_weight.view(D_out, N_in, B_in)
                // CPU: View 메타데이터.
                .view(&[d_out, n_in, b_in])
                // FP8:155 .permute(1, 2, 0)
                // CPU: View 메타데이터.
                .permute(&[1, 2, 0]),
        )
        // FP8:158 _fp8_blockwise_matmul(…)
        // CPU: Answer를 Option으로 전달.
        .ok()?;
        let mut activation_scaled =
            // FP8:162 partial = dequantize(q_partial, act_scale_inv)
            // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
            Tensor::empty(code::F32, &[tokens, n_in, d_out]);
        // FP8:161-162 q_partial.permute(1, 0, 2) · dequantize(…)
        // RNGD vector-maps 곱(MapBinary, 0x2b). 공식 pass FP route 0x546000
        op::mul(
            // FP8:162 partial [T, N_in, D_out]
            // CPU: 출력 View.
            activation_scaled.out(),
            // FP8:161 q_partial = q_partial.permute(1, 0, 2)
            // CPU: View 메타데이터.
            product.view().transpose(0, 1),
            // FP8:162 act_scale_inv
            // CPU: View 메타데이터.
            act_scale.view(),
        )
        // FP8:162 dequantize(q_partial, act_scale_inv)
        // CPU: Answer를 Option으로 전달.
        .ok()?;
        // FP8:165 w_scale_inv = scale_inv.t().view(1, N_in, N_out, 1)
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut weight_scale = Tensor::empty(code::F32, scale.sizes());
        // FP8:165 scale_inv FP32 값
        // RNGD vector-maps Convert [N, 1]. 공식 register file module 0xe
        op::copy(weight_scale.out(), *scale).ok()?;
        let mut partial =
            // FP8:166-167 partial = dequantize(partial, w_scale_inv)
            // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
            Tensor::empty(code::F32, &[tokens, n_in, n_out, b_out]);
        // FP8:167 partial = dequantize(partial, w_scale_inv)
        // RNGD vector-maps 곱(MapBinary, 0x2b). 공식 pass FP route 0x546000
        op::mul(
            // FP8:167 partial [T, N_in, N_out, B_out]
            // CPU: 출력 View.
            partial.out(),
            // FP8:166 partial = partial.view(T, N_in, N_out, B_out)
            // CPU: View 메타데이터.
            activation_scaled.view().view(&[tokens, n_in, n_out, b_out]),
            weight_scale
                // FP8:165 scale_inv.t().view(1, N_in, N_out, 1)
                // CPU: View 메타데이터.
                .view()
                // FP8:165 scale_inv.t()
                // CPU: View 메타데이터.
                .transpose(0, 1)
                // FP8:165 .view(1, N_in, N_out, 1) 앞 축
                // CPU: View 메타데이터.
                .unsqueeze(0)
                // FP8:165 .view(1, N_in, N_out, 1) 뒤 축
                // CPU: View 메타데이터.
                .unsqueeze(3),
        )
        // FP8:167 dequantize(partial, w_scale_inv)
        // CPU: Answer를 Option으로 전달.
        .ok()?;
        // FP8:170 output = partial.view(T, N_in, D_out).sum(dim=1)
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut summed = Tensor::empty(code::F32, &[tokens, d_out]);
        // FP8:170 partial.view(T, N_in, D_out).sum(dim=1), FP32 누산
        // RNGD: 한 원소 축의 합이 Convert가 되어 다음 Convert에 접힘.
        op::fold(
            // FP8:170 output [T, D_out]
            // CPU: 출력 View.
            summed.out(),
            // FP8:170 partial.view(T, N_in, D_out)
            // CPU: View 메타데이터.
            partial.view().view(&[tokens, n_in, d_out]),
            &[1],
            false,
            fold::SUM,
        )
        // FP8:170 .sum(dim=1)
        // CPU: Answer를 Option으로 전달.
        .ok()?;
        // FP8:176 output.view(orig_shape[:-1] + (D_out,))
        // CPU: 형상 vector.
        let mut output_shape = input.sizes().to_vec();
        // FP8:176 orig_shape[:-1] + (D_out,)
        // CPU: 마지막 extent.
        *output_shape.last_mut()? = d_out;
        // FP8:173 output = output.to(orig_dtype)
        // CPU 할당; stage 안에서는 장치 linear memory arena 자리.
        let mut output = Tensor::empty(code::BF16, &output_shape);
        // FP8:173 output = output.to(orig_dtype)
        // RNGD vector-maps Convert FP32→BF16(0x2b), 두 cluster 같은 행.
        op::copy(output.out(), summed.view().view(&output_shape)).ok()?;
        // FP8:176 return output.view(…)
        // CPU: 결과 소유권 반환.
        Some(output)
    }
}
