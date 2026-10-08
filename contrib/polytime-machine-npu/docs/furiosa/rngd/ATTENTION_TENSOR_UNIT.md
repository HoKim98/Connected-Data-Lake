# Attention leaf의 tensor unit 경로

`device/source_attention/separate.rs::attention_separate`는 stage key `dense_attention`이 true이면 row 경로([NATIVE_ATTENTION.md](NATIVE_ATTENTION.md)) 앞에 tensor unit 경로를 둔다. Stage description은 prefix 0, 또는 batch 1·prefix + Q = A인 attention stage에 key를 둔다.

`dense_dispatch` 조건: prefix 0, 또는 batch 1·A ≤ 256에서 prefix = A(K·V는 gather list의 cache row)나 prefix = A − Q(A ≥ `DECODE_POSITIONS` 128, 끝 Q 위치는 입력 K·V row); A ≥ 8, Q ≤ 1024, QH는 KV 배수·16 이하, H는 64 배수, A'(32 배수, 32 초과면 64 배수) ≤ 256, w = KV·A' ≤ 1024, H·w·2 ≤ 64 KiB, workspace 16 MiB 안, Q·K·V·출력 32 B 정렬. 나머지 호출은 row 경로다.

| 단계      | 배치                                                                                                                                                                                                                                       |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| stage     | A' 64·128: TUC batch 하나(`dense_stage`)가 key row를 `[KV, A', H]`로, value row를 slice 63으로(prefix 0은 transfer 하나, slot 목록은 32 위치씩 source-indirect) 옮기고 +0 row를 채우며, transpose engine의 `Vᵀ`를 `Vᵀ[c, g·A'+p]`로 옮긴다 |
| key·value | 그 밖: slot run 복사·32 row source-indirect(음수 slot +0 row), core gather, 8×8 TRN `Vᵀ`                                                                                                                                                   |
| mask      | token당 16 위치씩 `cmtst`·availability AND → FP32 weight(scale/+0)·offset(+0/floor) row, enabled 위치 0개 token flag                                                                                                                       |
| QK        | 내장 공유 행렬 본문 `S[Q·QH, w]` FP32                                                                                                                                                                                                      |
| 확률      | `native_softmax::emit_dense_probabilities`: PE 넷이 token run을 나누고 slice t에 token t의 KV block, FMA·Clip `bf16(s·weight + offset)`, max·지수 합·나눗셈 Main                                                                           |
| 균일      | enabled 위치 0개 token은 BF16(1/A) block 사본                                                                                                                                                                                              |
| PV        | 내장 공유 행렬 본문(K 64·128·256 compiled, 그 밖 runtime K) BF16                                                                                                                                                                           |

FMA는 finite score마다 source rounding 지점 `bf16(s·scale)`을 지킨다. 위치 A..A'의 key row는 +0이다: 잔여 byte의 무한·NaN score는 token 확률 전체를 가져간다. 확률 본문 PE별 descriptor는 zero fragment 뒤 `ER_CHUNK`다.

A < 128 decode는 row 경로다: row 경로는 source 산술 그대로 공식 정확 동률(' [' = ' Neighbor')의 공식 선택을 내고, tensor unit 경로는 그 동률을 BF16 한 step 기울인다.

## Hardware (14/2 head, H 64, npu:0:0-3)

| 위치 A            | tensor unit µs | row 경로 µs |
| ----------------- | -------------- | ----------- |
| 17                | 78             | 230         |
| 48 / 흩어진 slot  | 82 / 85        | 1213        |
| 112 / 흩어진 slot | 158 / 165      |             |
| 128 / 흩어진 slot | 161 / 170      | 17651       |
| 200               | 491            | 81353       |

- 음수 slot의 gather 48·128 위치(core stage): 105·202 µs.
- 128 위치: stage batch 9.6(흩어진 slot 13.6), mask 38, QK 51, 확률 30, PV 28 µs.
- decode(Q 1) tensor unit/row µs: A 33 71/52, 64 72/78, 101 92/148, 128 93/135, 200 132/1643.
- numpy source와 다른 원소: 128 위치까지 ≤ 33개(최대 6 ulp), 200·256 위치 73–114개.

```sh
rg -n 'fn dense_|const DENSE|const PADDED' contrib/polytime-machine-npu/src/compiler/device/source_attention/separate.rs
rg -n 'pub fn emit_dense_probabilities' contrib/polytime-machine-npu/src/compiler/native_softmax.rs
```
