# 단일 sequence prefill의 dense attention

`examples/ai-inference/qwen2.5-0.5b/guest/src/serving.rs::dense_prefill`은 batch 1 prefill을 두 contraction과 softmax 하나로 계산한다. CPU에서 값은 `attention_separate`와 같다: QK는 column 순서 FP32 합, softmax는 source 순서 그대로, PV는 위치 순서 합이고 다른 KV head 위치의 확률은 +0이다.

| 단계 | source 호출 | NPU 본문 |
|---|---|---|
| QK | `matmul_f32(Q[R·QH, H], K[A·KV, H])` → S[R·QH, A·KV] | stationary wide FP32 (K=H) |
| softmax | `softmax_rows(S, mask, P, R, QH, KV, A, scale)` | `native_softmax.rs` core 본문 |
| V 전치 | `transpose_bf16(V + kv·H, Vt + kv·A, A, H, KV·H, KV·A)` | `native_softmax.rs` 8×8 TRN 본문 |
| PV | `matmul_bf16(P[R·QH, KV·A], Vt[H, KV·A])` → 출력 row | stationary wide BF16 (K=KV·A) |

Row (t, h)의 확률은 `P[t·QH + h, g·A + p]`(g = h·KV/QH)에 놓이고 같은 row의 다른 KV block은 +0이다. 그래서 PV 결과 row가 곧 출력 `[T, QH, H]`의 row다.

Prefill attention의 word 17은 dense workspace byte 수다(layout `{"u64": dense}`, CPU runner는 0으로 row path를 쓴다). layout role의 `contraction_widths`가 K=KV·A를 matmul dispatch에 더한다. Workspace는 `min(A,128)` row 기준이라 A≤128 bucket이 dense path를 쓰고 큰 bucket은 `attention_separate`를 쓴다.

## softmax 본문

| 항목 | 규칙 |
|---|---|
| 범위 | mask row의 마지막 enabled 위치 n까지 8 위치 묶음(n8); 뒤 위치는 floor라 지수가 +0 |
| pass | scale·BF16 반올림·mask floor·max(4 위치 vector, `ld2`로 KV 2 분리) → `exp8` → 위치 순서 합(0..n) → 나눗셈·BF16 |
| 균일 row | mask가 모두 0인 token은 모든 head가 BF16(1/A) |
| DMA | token t+1 score·mask 적재와 token t-1 확률 저장이 token t 계산과 겹친다 |
| vector unit | 64 token·16 head 이하, A가 128의 배수: core는 BF16 masked score만 쓰고 max·지수 합·나눗셈은 vector unit이 한다([VECTOR_STREAM_FIELDS.md](VECTOR_STREAM_FIELDS.md)) |

prefill layer당(48 token + 1 trailing row, A=128): QK 80 µs, softmax 530 µs, PV 118 µs, 전치 16 µs. attention stage 1690 → 1113 µs.

```sh
rg -n 'fn dense_prefill|fn softmax_rows|fn transpose_bf16' examples/ai-inference/qwen2.5-0.5b/guest/src/serving.rs
rg -n 'pub fn emit_softmax_rows|pub fn emit_transpose_bf16|fn token' contrib/polytime-fxb-compiler/src/native_softmax.rs
```
