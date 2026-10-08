# GPT-OSS sink attention 본문의 두 경로

`contrib/polytime-machine-npu/src/compiler/native_sink_attention.rs::emit_attention`은 source `attend(words)`를 대체한다. 호출마다 형상이 tensor-unit 조건을 만족하면 tensor-unit 경로, 그 밖은 line 경로가 출력을 쓴다. 두 경로의 반올림 지점은 source와 같다: `bf16(dot·scale)`, sink에서 시작하는 strict `>` peak, `exp(sink − peak) + Σ exp(s − peak)`(열 순서), `bf16(w/den)`, `Σ p·v`(열 순서), BF16 출력.

## Tensor-unit 경로 (`tensor_attention`)

| 항목           | 값                                                                                                                                                                  |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 조건           | B 1, group 8, D 64, `M = G` = compile `max_columns` ≤ 256, 16 ≤ q ≤ M, q % 4 = 0, Qh·D·2 ≤ 8 KiB, 사용 가능 slot 1개 이상                                           |
| slot           | gather 항목 ≥ 0인 열의 slot·KVh 목록, 열마다 사용 가능 행 번호(사용 불가 열은 −1)와 valid byte                                                                      |
| K·V 적재       | `indexed_gather`: source-indirect transfer(행 단위 D·2 B, 항목 slot·KVh, table = cache + kv·D·2) 32행씩                                                             |
| workspace 행렬 | K 열 순서 [M, D], Vᵀ [D, M](사용 불가 열 0), query (t, j) 행 [q·8, D](q개 1 KiB fragment strided DMA), S [M, q·8] FP32, P [q·8, M] BF16, KV head별 합 [q·8, D] FP32 |
| 행렬 본문      | `native_matmul` F32 callable 하나(폭 64·M): S = K·Qᵀ(M행), O = P·V(q·8행, W = Vᵀ)                                                                                   |
| softmax        | token 4개 묶음: S 열 M개를 128 B fragment로 SCM에, mask 행, P 행 0 채움; token마다 8 head가 FP32 lane, 열마다 mask·valid 선택                                       |
| 출력           | token 4개 묶음마다 KV head별 FP32 합을 BF16으로 반올림해 출력 행에 한 copy                                                                                          |

S의 내적은 DPE 합 순서(16곱 root의 FP32 사슬)다. 사용 불가 열의 확률 0과 유한 V의 곱은 ±0이고, P·V 합은 선택 열의 합과 같다.

## Line 경로

query 행마다 KV head별 3 pass(점수·peak, 가중치·분모, 확률·값 합)를 chunk 256열 단위로 돈다. 선택 slot이 256행 안에 모이면 strided DMA 하나로, 넓게 퍼지면 `indexed_gather`로 stage에 싣는다. 점수는 `fmla vD, vT, vK.s[e]`(8 head lane)이고 slot 4개가 한 step에서 FMLA 사슬 8개와 전치 query 적재 하나를 함께 쓴다(남은 slot은 하나씩, 사슬마다 l 순서). 값 합은 8열 단위로 8 head의 합 16 register에 행마다 `fmla vAcc, vV, vP.s[j]`를 더한다. BF16·BF16 곱이 FP32에서 정확하므로 FMLA 값은 곱·합을 따로 반올림한 값과 같다. 두 경로 모두 phased 본문에서 같은 6 phase에 시간을 더한다(line 경로: staging setup, cache row gather operands, 가중치·분모 softmax).

## 수치

| 사례 (Qh 16, KVh 2, D 64)                                                                                                               | 시간           |
| --------------------------------------------------------------------------------------------------------------------------------------- | -------------: |
| prefill q128 M128 serve 호출 (operands 40·K·Qᵀ 16·softmax 733·P·V 18 µs ×2, output 354 µs)                                              | 1.97 ms        |
| 같은 형상 line 경로 serve 호출                                                                                                          | 11.2 ms        |
| decode q1 M128 line 경로 serve 호출 (setup 4.8, cache row gather 4×4.7, KV head마다 scores 14.8·softmax 4.8·values 15.1, output 1.6 µs) | 95.0 µs        |
| 단일 카드 q128 M128 / q256 M256                                                                                                         | 2.75 / 9.99 ms |

에뮬레이터 사례(`benchmarks/gpt-bodies-emulated-*`)는 source 참조와 원소 단위로 같고, q256 M256 serving 형식 한 행에서 `exp8`(binary64 기준 1 ulp)이 확률 반올림을 바꾼다. 장치 수치는 `benchmarks/rngd-gpt-attention-*`, `rngd-gpt-bodies-*`, `rngd-gpt-own-edf-*`에 있다.
