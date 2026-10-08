# Replay stage

exact-bucket stage의 stepped trace가 row 출력과 독립인 제어·주소만 담으면 stage는 그 call의 operator row 재생이다(`trace.rs` `ReplayEvent`, `lower/rngd/replay.rs`). 재생 stage는 static TUC command schedule 하나로 compile된다([LOWER_RNGD.md](LOWER_RNGD.md)).

| 단계 | 규칙                                                                                                                                      |
| ---- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| 주소 | row descriptor의 address word는 invocation word의 port, arena, rewrite 상수에서 센다; arena·상수는 stage 이미지 뒤 linear memory에 놓인다 |
| CPU  | row 하나라도 unit program이 받지 않는 stage는 CPU body로 돈다(`replay::schedulable`)                                                      |
| 상수 | rewrite가 더한 상수(BF16 단위 행렬)는 arena 뒤 linear memory에 load 때 놓인다                                                             |

`plan`(layout `replay_folds`)의 rewrite는 descriptor만 읽는다.

- 정확한 Convert(복사·확장)는 matrix factor·Convert reader로 접힌다.
- 상수 곱 MapBinary는 matrix row의 FP32 후처리 scale이 된다.
- masked safe-softmax 사슬은 Bool8 mask·scale을 받는 Softmax 하나가 된다.
- 출력을 아무 row도 읽지 않는 row는 빠진다.

matrix-body rewrite(`plan_rows`의 `matrix`)는 B를 K 방향 unit stride로 읽는 matrix body용이다.

- B가 N 방향 연속인 BF16 matrix row는 `I · B`(단위 행렬 곱, 원소마다 곱 하나)로 Bᵀ를 얻는다.
- B가 broadcast하는 batch 축(GQA)은 M이 된다.
- K > 1024이고 행당 출력 128 이하인 FP32 matrix row는 K를 고른 부분으로 나누고 부분 합을 Add로 더한다.

gateway·stage lowering은 traced plan을 먼저, 그다음 matrix-body rewrite plan을 compile하고, 모든 row가 compile되는 첫 plan을 쓴다.

`Planned::schedule`의 schedule 전용 rewrite:

- 깊이 1(K = 1)이고 bias·alpha·beta가 없는 FP32 matrix row는 원소곱 `y[.., m, n] = a[.., m, 0] · b[.., 0, n]`인 `MapBinary` Mul이 된다(a는 N 방향, b는 M 방향 broadcast; FP32 곱 하나의 반올림 한 번).
- index 하나를 call이 memory로 넘기는 `Scatter`는 entry index의 copy가 된다(`rows::Index`: entry에서 invocation word가 가리키는 정수 × 축 byte stride).
- FP64 temporary로 가는 `Reduce`를 FP32 Convert 하나만 읽으면 `Reduce`가 FP32를 바로 쓴다.
- `Softmax`의 FP32 temporary를 `Gemm` 하나만 factor A로 읽으면 `Softmax`가 BF16을 쓰고 `Gemm`이 BF16 A를 읽는다(`narrow_probabilities`): matrix row는 FP32 factor를 nearest-even BF16 row로 바꾼 뒤 곱하므로 곱하는 bit가 같고, 두 row는 같은 temporary 위에서 원소 stride를 지킨다.
- RMS 사슬 `bf16(γ · bf16(f32(x) · rsqrt(mean(f32(x)²) + ε)))`은 `Normalize` row 하나가 된다.
- SiLU gating 사슬 `bf16(bf16(f32(g) · sigmoid(f32(g))) · u)`는 `Gated` row 하나가 된다.
- 출력 행이 하나(M = 1)이고 bias·alpha·beta가 없는 matrix row의 temporary를 합 `y = gemm + r` 하나만 읽으면 matrix row가 `r`을 bias로 받아 `y`를 쓴다(FP32 합 + `r`의 반올림 한 번).
- matrix row의 dense FP32 temporary를 같은 원소 순서의 BF16 Convert 하나만 읽으면 matrix row가 BF16을 바로 쓴다(FP32 합의 nearest-even 반올림 한 번, Convert와 bit 동일).
- zeroed allocation을 읽기 전에 row들이 전부 쓰면 영 채움이 빠진다.
- 겹치거나 이어지는 store는 store 하나로 합쳐진다.

| Qwen2.5-0.5B decode layer (callee 776)    | row             |
| ----------------------------------------- | --------------- |
| 추적된 event                              | row 71, store 7 |
| `plan` + matrix-body rewrite + `schedule` | row 33, store 1 |
| `plan` + `schedule`                       | row 30, store 1 |

host에서 planned step과 추적된 row의 출력 차이는 KV·hidden 출력 relative L2 1.4e-3..1.6e-3, 결과 structure bit 동일이다(`benchmarks/rngd-schedule-*`).

```sh
rg -n 'pub fn plan_rows|pub fn schedulable|pub fn schedule|fn entry_indices|fn normalize_chains|fn whole_writes|fn transpose_factors|fn stack_rows|fn split_depth' contrib/polytime-machine-npu/src/compiler/lower/rngd/replay.rs
```
