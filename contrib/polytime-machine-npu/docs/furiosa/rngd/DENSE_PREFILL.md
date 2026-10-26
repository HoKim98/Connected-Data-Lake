# 단일 sequence prefill의 dense attention

Source 함수 `dense_prefill`은 batch 1 prefill을 두 행렬 곱과 softmax 하나로 계산한다. CPU에서 값은 `attention_separate`와 같다: QK는 column 순서 FP32 합, softmax는 source 순서 그대로, PV는 위치 순서 합이고 다른 KV head 위치의 확률은 +0이다.

| 단계    | source 호출                                             | NPU 본문                         |
| ------- | ------------------------------------------------------- | -------------------------------- |
| QK      | `matmul_f32(Q[R·QH, H], K[A·KV, H])` → S[R·QH, A·KV]    | stationary wide FP32 (K=H)       |
| softmax | `softmax_rows(S, mask, P, R, QH, KV, A, scale)`         | `native_softmax.rs` core 본문    |
| V 전치  | `transpose_bf16(V + kv·H, Vt + kv·A, A, H, KV·H, KV·A)` | `native_softmax.rs` 8×8 TRN 본문 |
| PV      | `matmul_bf16(P[R·QH, KV·A], Vt[H, KV·A])` → 출력 row    | stationary wide BF16 (K=KV·A)    |

Row (t, h)의 확률은 `P[t·QH + h, g·A + p]`(g = h·KV/QH)에 놓이고 같은 row의 다른 KV block은 +0이므로 PV 결과 row가 출력 `[T, QH, H]`의 row다.

Prefill attention의 word 17은 dense workspace byte 수다(layout `{"u64": dense}`, CPU runner는 0으로 row path를 쓴다). layout role의 `inner_widths`가 K=KV·A를 matmul dispatch에 더한다. Workspace는 `min(A,128)` row 기준이다: A≤128 bucket은 dense path, 큰 bucket은 `attention_separate`다.

## softmax 본문

| 항목        | 규칙                                                                                                                                                                                                                     |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 범위        | mask row의 마지막 enabled 위치 n까지 8 위치 묶음(n8); n8 밖 위치는 floor 값이라 지수가 +0                                                                                                                                |
| pass        | scale·BF16 반올림·mask floor·max(4 위치 vector, `ld2`로 KV 2 분리) → `exp8` → 위치 순서 합(0..n) → 나눗셈·BF16                                                                                                           |
| 균일 row    | mask가 모두 0인 token은 모든 head가 BF16(1/A)                                                                                                                                                                            |
| DMA         | token t+1 score·mask 적재와 token t-1 확률 저장이 token t 계산과 겹친다                                                                                                                                                  |
| vector unit | 64 token·16 head 이하, A가 32의 배수(head KV block은 64B fragment 단위): core는 BF16 masked score만 쓰고 max·지수 합·나눗셈은 vector unit이 한다([VECTOR_STREAM_FIELDS.md](VECTOR_STREAM_FIELDS.md))                     |
| bounded     | KV ≤ 2, A ≤ 1024, token·A ≤ 8192(A ≤ 128이면 64 token 묶음을 차례로): 묶음마다 transfer 하나가 mask row 전체를, 하나가 확률 row에 +0을 쓰고, slice row 길이는 n8 최댓값의 16 배수(enabled 위치 0개 token을 포함하면 A)다 |
| token batch | 최대 8 token이 score 적재(batch n8로 압축) 하나와 slice 저장 하나를 공유한다. mask는 token마다 lane mask로 한 번 펼치고 core pass는 8 위치씩 두 chain을 엇갈린다                                                         |

prefill attention stage: A 128은 48 token 409 µs·68 token 474 µs, A 64(48 token) 261 µs, A 96(68 token) 506 µs. 경로별 단일 본문(49 token·14 head·A 128, causal mask): core 565, vector unit 377.5, bounded 275, token batch 143 µs; 출력은 CPU 값과 같다.

```sh
rg -n 'pub fn emit_softmax_rows|pub fn emit_transpose_bf16|fn token' contrib/polytime-machine-npu/src/compiler/native_softmax.rs
```

짧은 prefill(프롬프트 `SMALL_DEPTH` 이하)의 `P·V`는 여러 query 행의 matrix row로 남는다: 그 곱을 FP32 vector row로 풀면 V와 P의 FP32 `Convert`가 2-byte fragment를 모은다(Llama-3.1-8B 프롬프트 8에서 layer마다 2.4 ms). Qwen2.5-0.5B 프롬프트 8의 TTFT는 matrix row로 8.74 ms, vector row로 24.07 ms다.
