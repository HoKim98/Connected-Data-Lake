# 입력 row TRF·weight 흐름 행렬 (streamed)

`contrib/polytime-machine-npu/src/compiler/native_matmul/streamed.rs`는 한 row 호출을 맡는다. 공유 행렬 본문(`emit_callable_shared`)은 layout bucket이 한 row(`MatmulPlan.max_rows` 1)이고 K가 stationary panel 폭 1024를 넘는 폭(Qwen down, K=4864)에 이 형식을 싣고, 형식 밖 호출과 K≤1024 폭은 [STATIONARY_MATMUL.md](STATIONARY_MATMUL.md)·[CROSS_SLICE_MATMUL.md](CROSS_SLICE_MATMUL.md) 경로로 이어진다.

| 단계       | 배치                                                                                                                                                                                                        |
| ---------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| slice SRAM | 입력 row `0x0`, sum `0x4000`(row마다 8 B), weight row `0x8000`부터 호출 전체가 상주                                                                                                                         |
| 몫         | PE마다 P=N/4 channel을 slice S개에 나눈다. channel `s·R + r`이 slice s의 row r(R=P/S). S는 DPE가 slice의 row를 전송 시간의 60 % 안에 끝내는 최소 약수(EXEC 계측값 기준, K=4864: 14)                         |
| chunk      | R을 최대 8 chunk(CR row, 2의 배수)로 나누고 chunk c weight는 tag 1+c. EXEC 묶음은 chunk마다 그 tag를 기다린 뒤 실행해 DPE가 전송을 뒤따른다                                                                 |
| TRF        | grouped GEMV Sub의 사본 하나 구성: fetch 4F word, flit F, write row F (MAC row 1)                                                                                                                           |
| DPE        | grouped GEMV Main: fetch `[2,F]`·strides `[2K,32]`, acc column 2, EXEC 하나가 slice마다 weight row 둘; Main0·Main1에 같은 image를 싣고 EXEC마다 SETSFR로 fetch base(`+0x18`)·commit base(`+0x108`)를 옮긴다 |
| 출력       | slice의 R sum(8 B씩 연속)을 fragment 하나로 lead SCM에 모으고(channel 순서), core가 각 8 B의 첫 값을 Y로 옮긴다(Y가 HBM이면 SCM 사본에서 PE마다 run 하나)                                                   |
| TUC        | core가 runtime에 묶음 표(command word·operand cell)를 만들어 ring tail에 싣는다                                                                                                                             |
| BF16       | Commit 변환 1이 sum을 nearest-even BF16으로 쓴다                                                                                                                                                            |

## 수치

product root는 K 연속 16개를 더하고 accumulator는 root를 K 순서로 하나의 FP32 사슬로 더한다. 단일 본문의 출력 byte는 stationary·K-group 형식과 같다(QKV·O·gate·up·down). 꼬리가 긴 SiLU·up 분포의 FP32 출력은 K-group과 896개 중 847개가 다르다(float64 기준 최대 상대 오차 streamed 6.3e−7, K-group 1.8e−7).

## 하드웨어 계측 (고정 VM, fused PE 4)

| 구성                                  | 결과                                                                                     |
| ------------------------------------- | ---------------------------------------------------------------------------------------- |
| EXEC 하나(row 둘)                     | 0.43 µs (K=896), 1.25 µs (K=4864); 같은 slice로 weight DMA가 흐르면 더 길다              |
| 상주 weight·끝 gather 한 번           | down 896×4864 BF16 38.0 µs (S=14), K-group 56.6 µs                                       |
| 같은 구성, down S=28                  | 41.8 µs: 마지막 EXEC·gather 단계 31.5 µs                                                 |
| 같은 구성, gate 1×4864×896            | 39.8 µs, stationary 32.6 µs: 4864 cell pack 6.5 µs, gather 대기 12.7 µs                  |
| chunk마다 8 B fragment gather(S·CR개) | fragment당 21 ns로 weight DMA queue를 막는다: gate 98 µs. 그래서 gather는 끝에 한 번이다 |

```sh
rg -n 'fn least_slices|fn weight_chunk|fn push_chunks|fn pack|pub\(super\) fn emit' contrib/polytime-machine-npu/src/compiler/native_matmul/streamed.rs
```
