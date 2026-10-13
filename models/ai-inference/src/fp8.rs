//! 원문: Furiosa NPU 패치본 SDK 2026.3.0의 site-packages/furiosa/models/.
//! 인용한 Python 21개 파일은 설치된 SDK 2026.4.0b7과 바이트 단위로 일치한다.
//! 아래 좌표는 Python 연산 또는 그 연산의 Rust 저장공간·형상 어댑터를 가리킨다.
//! FP8 = core/quantization/kernels/rngd/fp8_linear.py.
//! LINEAR = core/operators/linear.py.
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

//! Furiosa `rngd_fp8_dq_linear`, preserving its FP32 block products,
//! activation and weight scales, reduction and final BF16 cast.

use crate::{
    layer::{Linear as Dense, parameter},
    model::Tensors,
};
use wasm_direct_core::math::{
    kernel::{code, fold},
    op::{self, Tensor, View},
};

/// Dense BF16 or Furiosa dynamic FP8 projection, selected by its weights.
pub enum Linear {
    /// An unquantized projection.
    // 원문 FP8:128-146.
    // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
    Dense(Dense),
    /// FP8 E4M3 weights and their block scales.
    Dynamic { weight: View, scale: View },
}

impl Linear {
    /// Binds the parameters of a dense or dynamic FP8 reference layer.
    pub fn new(tensors: &Tensors, name: &str, bias: bool) -> Option<Self> {
        // 원문 FP8:128-146.
        // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
        let weight = parameter(tensors, &alloc::format!("{name}.weight"))?;
        if weight.encoding != code::F8E4M3 {
            // 원문 FP8:128-146.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            return Dense::new(tensors, name, bias).map(Self::Dense);
        }
        if bias {
            return None;
        }
        // 원문 FP8:128-146.
        // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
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
        // 원문 FP8:128-146.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(Self::Dynamic { weight, scale })
    }

    /// `LinearLayer.compute`, with one operator per reference operation.
    #[inline(never)]
    pub fn forward(&self, input: View) -> Option<Tensor> {
        let Self::Dynamic { weight, scale } = self else {
            // 원문 FP8:100-176.
            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
            let Self::Dense(dense) = self else {
                return None;
            };
            // 원문 LINEAR:134.
            // CPU 호출→RNGD DPE/vector. layer.rs 또는 fp8.rs의 Linear 참조.
            return dense.forward(input);
        };
        // 원문 FP8:138-146.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let (d_out, d_in) = (weight.extents[0], weight.extents[1]);
        // 원문 FP8:138-146.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let (n_out, n_in) = (scale.extents[0], scale.extents[1]);
        // 원문 FP8:138-146.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let (b_out, b_in) = (d_out / n_out, d_in / n_in);
        // 원문 FP8:138-146.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        if input.sizes().last().copied()? != d_in {
            return None;
        }
        // 원문 FP8:138-146.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let tokens = input.sizes()[..input.rank - 1].iter().product();
        let shape = [tokens, n_in, b_in];
        // act = activation.view(T, N_in, B_in).to(torch.float32)
        // 원문 FP8:29.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut act = Tensor::empty(code::F32, &shape);
        // 원문 FP8:29.
        // RNGD: 복사 DMA_W/WAIT; 형 변환 EXEC(0x2b) fetch/commit.
        op::copy(act.out(), input.view(&shape)).ok()?;
        // 원문 FP8:30.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut absolute = Tensor::empty(code::F32, &shape);
        // 원문 FP8:30.
        // RNGD: LOADSFR→EXEC(0x2b), And(0x7fffffff)→WAIT
        op::abs(absolute.out(), act.view()).ok()?;
        // 원문 FP8:30.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut maximum = Tensor::empty(code::F32, &[tokens, n_in, 1]);
        // 원문 FP8:30.
        // RNGD: LOADSFR→EXEC(0x20b/0x2b), VRU(Max)→WAIT
        op::amax(maximum.out(), absolute.view(), &[2], true).ok()?;
        // scale_inv = absmax / 448 + 1e-6
        // 원문 FP8:30.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut divided = Tensor::empty(code::F32, maximum.sizes());
        // 원문 FP8:30.
        // RNGD: LOADSFR→EXEC(0x2b), Div→WAIT
        op::div_scalar(divided.out(), maximum.view(), 448.0).ok()?;
        // 원문 FP8:30.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut act_scale = Tensor::empty(code::F32, maximum.sizes());
        // 원문 FP8:30.
        // RNGD: LOADSFR→EXEC(0x2b), FMA(Add)/stream Clip(AddF)→WAIT
        op::add_scalar(act_scale.out(), divided.view(), 1e-6, 1.0).ok()?;
        // 원문 FP8:31.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut quotient = Tensor::empty(code::F32, &shape);
        // 원문 FP8:31.
        // RNGD: LOADSFR→EXEC(0x2b), Div→WAIT
        op::div(quotient.out(), act.view(), act_scale.view()).ok()?;
        // 원문 FP8:31.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut quantized = Tensor::empty(code::F8E4M3, &shape);
        // 원문 FP8:31.
        // RNGD: 복사 DMA_W/WAIT; 형 변환 EXEC(0x2b) fetch/commit.
        op::copy(quantized.out(), quotient.view()).ok()?;
        // bmm(q_act.float(), q_weight.float())
        // 원문 FP8:53.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut q_act = Tensor::empty(code::F32, &shape);
        // 원문 FP8:53.
        // RNGD: 복사 DMA_W/WAIT; 형 변환 EXEC(0x2b) fetch/commit.
        op::copy(q_act.out(), quantized.view()).ok()?;
        // 원문 FP8:54.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut q_weight = Tensor::empty(code::F32, weight.sizes());
        // 원문 FP8:54.
        // RNGD: 복사 DMA_W/WAIT; 형 변환 EXEC(0x2b) fetch/commit.
        op::copy(q_weight.out(), *weight).ok()?;
        // 원문 FP8:52-55.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut product = Tensor::empty(code::F32, &[n_in, tokens, d_out]);
        // 원문 FP8:52-55.
        // RNGD 후보: FP32 BMM의 형상·자료형 조건에 따라 DPE/벡터로 전개 (lower/rngd/dpe.rs).
        op::bmm(
            // 원문 FP8:52-55.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            product.out(),
            // 원문 FP8:52-55.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            q_act.view().transpose(0, 1),
            q_weight
                // 원문 FP8:52-55.
                // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
                .view()
                // 원문 FP8:52-55.
                // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
                .view(&[d_out, n_in, b_in])
                // 원문 FP8:52-55.
                // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
                .permute(&[1, 2, 0]),
        )
        // 원문 FP8:52-55.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        .ok()?;
        let mut activation_scaled =
            // 원문 FP8:161-162.
            // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
            Tensor::empty(code::F32, &[tokens, n_in, d_out]);
        // 원문 FP8:161-162.
        // RNGD: LOADSFR→EXEC(0x2b), Mul0/stream FMA(MulF)→WAIT
        op::mul(
            // 원문 FP8:161-162.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            activation_scaled.out(),
            // 원문 FP8:161-162.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            product.view().transpose(0, 1),
            // 원문 FP8:161-162.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            act_scale.view(),
        )
        // 원문 FP8:161-162.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        .ok()?;
        // 원문 FP8:165.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut weight_scale = Tensor::empty(code::F32, scale.sizes());
        // 원문 FP8:165.
        // RNGD: 복사 DMA_W/WAIT; 형 변환 EXEC(0x2b) fetch/commit.
        op::copy(weight_scale.out(), *scale).ok()?;
        let mut partial =
            // 원문 FP8:166-167.
            // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
            Tensor::empty(code::F32, &[tokens, n_in, n_out, b_out]);
        // 원문 FP8:166-167.
        // RNGD: LOADSFR→EXEC(0x2b), Mul0/stream FMA(MulF)→WAIT
        op::mul(
            // 원문 FP8:166-167.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            partial.out(),
            // 원문 FP8:166-167.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            activation_scaled.view().view(&[tokens, n_in, n_out, b_out]),
            weight_scale
                // 원문 FP8:166-167.
                // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
                .view()
                // 원문 FP8:166-167.
                // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
                .transpose(0, 1)
                // 원문 FP8:166-167.
                // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
                .unsqueeze(0)
                // 원문 FP8:166-167.
                // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
                .unsqueeze(3),
        )
        // 원문 FP8:166-167.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        .ok()?;
        // 원문 FP8:170.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut summed = Tensor::empty(code::F32, &[tokens, d_out]);
        // 원문 FP8:170; 입력·출력과 누산 descriptor를 FP32로 유지.
        // RNGD: LOADSFR→EXEC(0x20b/0x2b), VRU(Add)→WAIT.
        op::fold(
            // 원문 FP8:170.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            summed.out(),
            // 원문 FP8:170.
            // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
            partial.view().view(&[tokens, n_in, d_out]),
            &[1],
            false,
            fold::SUM,
        )
        // 원문 FP8:170.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        .ok()?;
        // 원문 FP8:173-176.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let mut output_shape = input.sizes().to_vec();
        // 원문 FP8:173-176.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        *output_shape.last_mut()? = d_out;
        // 원문 FP8:173-176.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut output = Tensor::empty(code::BF16, &output_shape);
        // 원문 FP8:173-176.
        // RNGD: 복사 DMA_W/WAIT; 형 변환 EXEC(0x2b) fetch/commit.
        op::copy(output.out(), summed.view().view(&output_shape)).ok()?;
        // 원문 FP8:173-176.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some(output)
    }
}
