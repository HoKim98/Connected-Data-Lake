# Attention leaf의 tensor unit 경로

`device_separate_attention.rs::attention_separate`는 stage key `dense_attention`이 true이면 row 경로([NATIVE_ATTENTION.md](NATIVE_ATTENTION.md)) 앞에 tensor unit 경로를 둔다. Gateway trace(`hinted.rs`)는 prefix 0, 또는 batch 1·prefix + Q = A인 attention stage에 key를 둔다. `--fxb` layout은 prefill attention role에 `dense_attention: true`·word 15 = 0을 두고 `descriptor.rs::kernelwise_stages`가 role key를 stage에 싣는다.

`dense_dispatch` 조건: prefix 0, 또는 batch 1·A ≤ 256에서 prefix = A(K·V는 gather list의 cache row)나 prefix = A − Q(A ≥ `DECODE_POSITIONS` 128, 끝 Q 위치는 입력 K·V row); A ≥ 8, Q ≤ 1024, QH는 KV 배수·16 이하, H는 64 배수, A'(32 배수, 32 초과면 64 배수) ≤ 256, w = KV·A' ≤ 1024, H·w·2 ≤ 64 KiB, workspace 16 MiB 안, Q·K·V·출력 32 B 정렬. 나머지 호출은 row 경로다.

| 단계 | 배치 |
|---|---|
| key | A row 복사(gather는 오름차순 slot run마다 하나, 그 밖 row는 32 row씩 source-indirect transfer, 음수 slot은 +0 row), KV head별 core gather, 위치 A..A'의 +0 row, `[KV, A', H]` stage |
| mask | token당 16 위치씩 `cmtst`·availability AND → FP32 weight(scale/+0)·offset(+0/floor) row, enabled 위치 0개 token flag |
| value | 8×8 TRN으로 `Vᵀ[c, g·A'+p]`, A 밖 +0 |
| QK | 내장 공유 행렬 본문 `S[Q·QH, w]` FP32 |
| 확률 | `native_softmax::emit_dense_probabilities`: slice t에 token t의 head별 KV block, FMA·Clip `bf16(s·weight + offset)`, max·지수 합·나눗셈 Main |
| 균일 | enabled 위치 0개 token은 BF16(1/A) block 사본을 받는다 |
| PV | 내장 공유 행렬 본문(K 64·128·256 compiled, 그 밖 runtime K) BF16 |

FMA는 finite score마다 source rounding 지점 `bf16(s·scale)`을 지킨다. 위치 A..A'의 key row는 +0이다: 잔여 byte의 무한·NaN score는 token 확률 전체를 가져간다. 확률 본문 chunk descriptor 영역은 `ER_PAIR` 아래 `ER_DESCRIPTORS + 512`이고, 두 영역이 겹치면 TUC status 37로 멈춘다.

A < 128 decode는 row 경로다: row 경로는 source 산술 그대로 공식 정확 동률(' [' = ' Neighbor')의 공식 선택을 내고, tensor unit 경로는 그 동률을 BF16 한 step 기울인다.

## Hardware (14/2 head, H 64, npu:0:0-3)

| 위치 A | tensor unit µs | row 경로 µs |
|---|---|---|
| 17 | 69 | 230 |
| 48 | 92 | 1213 |
| 85 | 187 | 4515 |
| 128 | 225 | 17651 |
| 200 | 605 | 81353 |
| 256 | 732 | |

- gather 48·85·128·200·256 위치: 99·195·235·611·746 µs; serve stage A 64·96: 114·233 µs.
- 128 위치: key 16, mask 37, value 26, QK 50, 확률 64, PV 28 µs. 확률 본문 A' 128·256은 51·213 µs, 96·224는 78·393 µs.
- decode(Q 1) tensor unit/row µs: A 33 71/52, 64 72/78, 101 92/148, 128 93/135, 200 132/1643.
- numpy source 대비 128 위치까지 1 ulp 원소 ≤ 15개(gather 128은 26개), 200·256 위치 73–114 원소.

```sh
rg -n 'fn dense_|const DENSE|const PADDED' contrib/polytime-fxb-compiler/src/device_separate_attention.rs
rg -n 'pub fn emit_dense_probabilities' contrib/polytime-fxb-compiler/src/native_softmax.rs
```
