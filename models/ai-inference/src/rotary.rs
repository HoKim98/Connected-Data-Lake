//! 원문: Furiosa NPU 패치본 SDK 2026.3.0의 site-packages/furiosa/models/.
//! 인용한 Python 21개 파일은 설치된 SDK 2026.4.0b7과 바이트 단위로 일치한다.
//! 아래 좌표는 Python 연산 또는 그 연산의 Rust 저장공간·형상 어댑터를 가리킨다.
//! ROPE = core/operators/rotary_embedding.py.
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

//! The rotary embedding of the Furiosa decoders,
//! `furiosa.models.core.layers.rotary_embedding.RotaryEmbeddingLayer` over
//! `RotaryEmbeddingOp`: the checkpoint publishes `cos_sin_cache`, one 2×2
//! rotation matrix per position and frequency (`[max_position, rotary_dim /
//! 2, 2, 2]`); the layer gathers the matrices of the step's positions and
//! turns every (xₖ, yₖ) pair of the query and key heads through the
//! exported batched-matrix branch of `_apply_rotary_emb`, one
//! `wasm_direct_core::math::op` call per reference operator, in the
//! reference order and dtypes.

use wasm_direct_core::math::op::{self, Tensor, View};

use crate::{layer::parameter, model::Tensors};

/// `RotaryEmbeddingLayer` with its published rotary-matrix cache.
pub struct RotaryEmbeddingLayer {
    /// `[max_position, rotary_dim / 2, 2, 2]`.
    pub cos_sin_cache: View,
    /// Width of one attention head.
    pub head_size: usize,
    /// The leading channels of every head the rotation turns.
    pub rotary_dim: usize,
    /// Whether a head pairs its two halves (Neox style) rather than
    /// neighbouring channels (GPT-J style).
    pub is_neox_style: bool,
}

/// `x.view(*x.shape[:-1], first, second)`: the last axis of `x` split in
/// two, its stride kept.
fn split_last(x: View, first: usize, second: usize) -> Option<View> {
    let rank = x.rank;
    let stride = x.strides[rank - 1];
    let mut extents = x.extents;
    let mut strides = x.strides;
    extents[rank - 1] = first;
    extents[rank] = second;
    // 원문 ROPE:168-175; stride 보존은 Rust View 어댑터.
    // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
    strides[rank - 1] = stride.checked_mul(isize::try_from(second).ok()?)?;
    strides[rank] = stride;
    // 원문 ROPE:168-175; stride 보존은 Rust View 어댑터.
    // CPU View: 주소·형상·stride 구성; 자체 텐서 명령 없음.
    Some(View::new(
        x.address,
        x.encoding,
        &extents[..=rank],
        &strides[..=rank],
    ))
}

/// `_apply_rotary_emb(z, rotary_matrix, is_interleaved)` on its export
/// branch: `z` `[..., heads, rotary_dim]`, `rotary_matrix` `[..., rotary_dim
/// / 2, 2, 2]` without the head axis; the answer is `[..., heads,
/// rotary_dim]`.
pub fn apply_rotary_emb(
    z: View,
    rotary_matrix: View,
    is_interleaved: bool,
) -> Option<Tensor> {
    let rank = z.rank;
    let width = z.extents[rank - 1];
    let pair_dim = width / 2;
    // z = z.view(*z.shape[:-1], pair_dim, 2), or z.view(*z.shape[:-1], 2,
    // pair_dim).transpose(-2, -1)
    let z = if is_interleaved {
        // 원문 ROPE:156-175.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        split_last(z, pair_dim, 2)?
    } else {
        // 원문 ROPE:156-175.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        split_last(z, 2, pair_dim)?.transpose(rank - 1, rank)
    };
    // The Furiosa export branch casts the matrices and uses one bmm:
    // products accumulate together before the cast to the output dtype.
    let heads = z.extents[z.rank - 3];
    // 원문 ROPE:156-175.
    // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
    let positions = z.sizes()[..z.rank - 3]
        // 원문 ROPE:156-175.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        .iter()
        // 원문 ROPE:156-175.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        .try_fold(1_usize, |count, &extent| count.checked_mul(extent))?;
    // 원문 ROPE:178.
    // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
    let batches = positions.checked_mul(pair_dim)?;
    // 원문 ROPE:178.
    // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
    let mut matrices = Tensor::empty(z.encoding, rotary_matrix.sizes());
    // 원문 ROPE:178.
    // RNGD: 복사 DMA_W/WAIT; 형 변환 EXEC(0x2b) fetch/commit.
    op::copy(matrices.out(), rotary_matrix).ok()?;
    // 원문 ROPE:200.
    // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
    let matrices = matrices.reshaped(&[batches, 2, 2]);

    // z.transpose(-2, -3).transpose(-1, -2).reshape([-1, 2, heads])
    let transposed = z
        // 원문 ROPE:202.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        .transpose(z.rank - 2, z.rank - 3)
        // 원문 ROPE:202.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        .transpose(z.rank - 1, z.rank - 2);
    // 원문 ROPE:202.
    // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
    let mut columns = Tensor::empty(z.encoding, transposed.sizes());
    // 원문 ROPE:202.
    // RNGD: 복사 DMA_W/WAIT; 형 변환 EXEC(0x2b) fetch/commit.
    op::copy(columns.out(), transposed).ok()?;
    // 원문 ROPE:202.
    // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
    let columns = columns.reshaped(&[batches, 2, heads]);
    // 원문 ROPE:205.
    // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
    let mut rotated = Tensor::empty(z.encoding, &[batches, 2, heads]);
    // 원문 ROPE:205.
    // RNGD: K=2 BF16은 LOADSFR→EXEC(0x2b), FP32 Mul0/Add 후 BF16 저장 (replay.rs의 소행렬 전개).
    op::matmul(rotated.out(), matrices.view(), columns.view()).ok()?;

    // Fold the batch dimensions back, then restore [..., heads, pair, 2].
    // 원문 ROPE:206-209.
    // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
    let mut folded = z.sizes()[..z.rank - 3].to_vec();
    // 원문 ROPE:206-209.
    // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
    folded.extend_from_slice(&[pair_dim, 2, heads]);
    let rotated = rotated
        // 원문 ROPE:206-209.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        .view()
        // 원문 ROPE:206-209.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        .view(&folded)
        // 원문 ROPE:206-209.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        .transpose(z.rank - 1, z.rank - 2)
        // 원문 ROPE:206-209.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        .transpose(z.rank - 2, z.rank - 3);
    // 원문 ROPE:206-209.
    // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
    let mut z_rot = Tensor::empty(z.encoding, z.sizes());
    // 원문 ROPE:206-209.
    // RNGD: 복사 DMA_W/WAIT; 형 변환 EXEC(0x2b) fetch/commit.
    op::copy(z_rot.out(), rotated).ok()?;
    // 원문 ROPE:206-209.
    // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
    let mut stacked = z.sizes().to_vec();
    // z_rot = z_rot.transpose(-2, -1).contiguous()
    if !is_interleaved {
        // 원문 ROPE:235.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        stacked.swap(rank - 1, rank);
        // 원문 ROPE:235.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut chunked = Tensor::empty(z.encoding, &stacked);
        // 원문 ROPE:235.
        // RNGD: 복사 DMA_W/WAIT; 형 변환 EXEC(0x2b) fetch/commit.
        op::copy(chunked.out(), z_rot.view().transpose(rank - 1, rank)).ok()?;
        z_rot = chunked;
    }
    // z_rot = z_rot.reshape(*z_rot.shape[:-2], -1)
    // 원문 ROPE:238.
    // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
    let mut flat = z.sizes()[..rank].to_vec();
    flat[rank - 1] = width;
    // 원문 ROPE:238.
    // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
    Some(z_rot.reshaped(&flat))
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
        let cos_sin_cache =
            // 원문 core/layers/rotary_embedding.py:75-91.
            // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
            parameter(tensors, &alloc::format!("{name}.cos_sin_cache"))
                // 원문 core/layers/rotary_embedding.py:75-91.
                // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
                .or_else(|| {
                    // 원문 core/layers/rotary_embedding.py:75-91.
                    // CPU: 설정·체크포인트 바인딩. NPU 명령은 forward에서 생성.
                    tensors.iter().find_map(|(key, cache)| {
                        // 원문 core/layers/rotary_embedding.py:75-91.
                        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
                        (key.ends_with(".rotary_emb.cos_sin_cache")
                            // 원문 core/layers/rotary_embedding.py:75-91.
                            // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
                            && cache.extents[1].checked_mul(2)
                                // 원문 core/layers/rotary_embedding.py:75-91.
                                // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
                                == Some(rotary_dim))
                        // 원문 core/layers/rotary_embedding.py:75-91.
                        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
                        .then_some(*cache)
                    })
                })?;
        // 원문 core/layers/rotary_embedding.py:75-91.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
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
        positions: View,
        query: View,
        key: View,
    ) -> Option<(Tensor, Tensor)> {
        // rotary_matrix = cos_sin_cache[positions]
        let table = self.cos_sin_cache;
        // 원문 ROPE:578.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let mut gathered = positions.sizes().to_vec();
        // 원문 ROPE:578.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        gathered.extend_from_slice(&table.sizes()[1..]);
        // 원문 ROPE:578.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut rotary_matrix = Tensor::empty(table.encoding, &gathered);
        // 원문 ROPE:578.
        // RNGD: DMA_W→WAIT 전송·간접 선택. Fill·Arange는 상수 staging.
        op::index_select(rotary_matrix.out(), table, 0, positions).ok()?;
        if self.rotary_dim != table.extents[1] * 2 {
            return None;
        }
        // 원문 ROPE:597-608.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        Some((
            // 원문 ROPE:597-608.
            // CPU 호출→RNGD stage. 하위 op의 DMA_W/LOADSFR/EXEC/WAIT 실행.
            self.rotate(query, rotary_matrix.view())?,
            // 원문 ROPE:597-608.
            // CPU 호출→RNGD stage. 하위 op의 DMA_W/LOADSFR/EXEC/WAIT 실행.
            self.rotate(key, rotary_matrix.view())?,
        ))
    }

    /// One of the query and the key: `x.view(*x.shape[:-1], -1, head_size)`,
    /// its first `rotary_dim` channels turned, the rest passed,
    /// `torch.cat((x_rot, x_pass), dim=-1)` and `x.view(x_shape)`.
    fn rotate(&self, x: View, rotary_matrix: View) -> Option<Tensor> {
        // 원문 ROPE:594-595.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let x_shape = x.sizes();
        let last = x.rank - 1;
        // 원문 ROPE:594-595.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let heads = x_shape[last].checked_div(self.head_size)?;
        // 원문 ROPE:594-595.
        // 호스트 CPU: 값·분기·소유권. stage 내부는 NPU PE(AArch64)의 주소·상수 계산.
        let x = split_last(x, heads, self.head_size)?;
        // 원문 ROPE:596-598.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let x_rot = x.slice(last + 1, 0, self.rotary_dim, 1);
        let x_rot =
            // 원문 ROPE:596-598.
            // CPU 호출→RNGD stage. 하위 op의 DMA_W/LOADSFR/EXEC/WAIT 실행.
            apply_rotary_emb(x_rot, rotary_matrix, !self.is_neox_style)?;
        // 원문 ROPE:600.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        let x_pass = x.slice(last + 1, self.rotary_dim, self.head_size, 1);
        // 원문 ROPE:601.
        // CPU: 텐서 메모리·수명. stage 채택 시 RNGD scratch/입출력 배치.
        let mut out = Tensor::empty(x.encoding, x.sizes());
        // 원문 ROPE:601.
        // RNGD: DMA_W→WAIT 전송·간접 선택. Fill·Arange는 상수 staging.
        op::cat(out.out(), &[x_rot.view(), x_pass], last + 1).ok()?;
        // 원문 ROPE:613.
        // CPU: 주소·shape/stride. NPU 명령은 이 View를 받는 op가 결정.
        Some(out.reshaped(x_shape))
    }
}
