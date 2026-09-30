# K 부분 합산 실행 배치

`native_matmul/device.rs`의 G>1 schedule은 FP32 부분 합과 VPU Add를 이어 실행한다.
원형 GAT의 증가 순서 FP32 fold는 `DPE_TILING.md`와 `QWEN_GAT_FIELDS.md`에 기록한다.

| 구간 | 주소·형상 | 내용 |
| --- | --- | --- |
| DPE output SRAM | slice마다 `0x1000` | Time·outer 순서의 32B packet |
| HBM 부분 합 | `output + g×4096 + n×32` | group g·열 n의 FP32 첫 word |
| VPU 입력 HBM | `staging + (g×64+s)×32` | lane0=열s, lane1=열s+64, lane2..7=zero |
| VPU 입력 SRAM | `0x10000000 + s×0x400000` | 현재 부분 합 g의 packet |
| VPU RHS SRAM | `0x10000200 + s×0x400000` | 앞 합의 packet을 8회 반복해 VRF preload |
| VPU 출력 SRAM | `0x10001000 + s×0x400000` | lane0·1의 FP32 합 또는 BF16 합 |
| VPU 출력 HBM | `staging + 64×G×32 + s×32` | 64개 합산 packet |
| 최종 출력 HBM | `output + n×32` | 128개 첫 scalar |

workspace는 input + max(weight panel bytes, `64×G×32+2048`) + `4096×G`다.
weight panel은 SRAM에 상주하며, 사용을 마친 HBM weight workspace를 VPU staging으로 쓴다.
행렬의 입력 행은 한 행씩 처리한다. 각 행의 부분 합산 직후 결과를 public output에 복사한다.
G는 runtime pointer·matrix 형상으로 4·8·16·64를 선택한다.

group0의 packet을 정수 transfer로 accumulator에 복사한다.
group1부터 마지막까지 `device_vector::binary_configuration(Add,F32)`로 같은 열을 더한다.
Main fetch `+0x1c=8`, limits `[4,1…]`, stride8B·flits1·words4다.
FP route `+0x338=0x100006`, FMA mode `+0x340=0x00010001`, upper word `+0x344=0x00f00000`이다.
VRF reader0 module0a·ContiguousRead26이 앞 합의 FP32 값을 FMA RHS에 전달한다.
BF16 결과는 Commit `+0x100=1`, output width `+0x10d=16`을 쓴다.
DMA input의 axis1=64·source stride32·destination stride `0x400000`이다.
각 fold는 output seed DMA → input DMA → RHS DMA → StoVRF register13 → Main register image → `EXEC2b` → output DMA를 수행한다.

```sh
sed -n '1,180p' contrib/polytime-fxb-compiler/src/native_matmul/group_sum.rs
sed -n '70,180p' contrib/polytime-fxb-compiler/src/native_matmul/device.rs
cargo build --locked --release -p polytime-fxb-compiler --bin polytime-fxb
/mnt/build/connected-data-lake/target/release/polytime-fxb compile --polyasm /mnt/build/polytime-goal2-qwen/qwen-final-bf16-whole-dpe.poly --model /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct --layout /mnt/build/polytime-goal2-qwen/layout-wtl-fused.json --loader-identity /mnt/build/polytime-npu-work/qwen-serving-aligned/loader.json --output /mnt/build/polytime-goal2-qwen/qwen-wtl-ksplit-vpu-bf16.fxb
```

runtime은 integer register로 packet을 이동하고 Tensor Unit·VPU로 곱과 합을 계산한다.
