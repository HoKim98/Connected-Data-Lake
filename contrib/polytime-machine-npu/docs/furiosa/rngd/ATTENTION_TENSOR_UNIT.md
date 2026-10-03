# Attention leaf의 tensor unit 경로

`device_separate_attention.rs`의 `attention_separate` 본문은 stage key `dense_attention`이 true이면 row 경로([NATIVE_ATTENTION.md](NATIVE_ATTENTION.md)) 앞에 tensor unit 경로를 둔다. Gateway trace(`hinted.rs`)는 attention leaf가 prefix 0으로, 또는 batch 1의 prefix + Q = A(decode step)로 실행된 stage에 key를 둔다. `--fxb` layout은 prefill attention role에 `dense_attention: true`와 word 15 = 0을 두고 `descriptor.rs::kernelwise_stages`가 role key를 stage에 싣는다: `sequence_attention`의 prefix = A gather 호출이 이 경로를 탄다(serve stage A=64 170 µs·A=96 254 µs, model `dense_prefill` 268·636 µs).

`dense_dispatch` 조건: prefix 0, 또는 batch 1·A ≤ 256에서 prefix = A(key·value는 gather list의 cache row)나 prefix = A − Q(prefix 위치는 gather list, 뒤 Q 위치는 현재 K·V row; A ≥ `DECODE_POSITIONS` 128); A ≥ 8, Q ≤ 1024, QH는 KV의 배수이고 16 이하, H는 64 배수, A'(32 배수, 32 초과면 64 배수) ≤ 256, w = KV·A' ≤ 1024, H·w·2 ≤ 64 KiB, workspace 16 MiB 안, Q·K·V·출력 32 B 정렬. 나머지 호출은 row 경로다.

| 단계 | 배치 |
|---|---|
| key | A row 복사 하나(gather는 오름차순 slot run마다 하나, 내림차순 run은 오름차순 span 복사 하나 뒤 core가 frame row를 뒤집는다, 음수 slot은 +0 row, prefix 뒤 현재 row는 복사 하나), KV head별 core gather와 위치 A..A'의 +0 row, `[KV, A', H]` stage(KV·A'·H·2 ≤ 32 KiB이면 복사 하나) |
| mask | token당 16 위치씩 `cmtst`·availability byte AND → FP32 weight(scale/+0)·offset(+0/floor) row, enabled 위치 0개인 token의 flag; chunk 하나인 호출은 weight·offset row를 workspace 간격 그대로 두고 복사 하나로 옮긴다 |
| value | 위치 chunk의 8×8 TRN으로 `Vᵀ[c, g·A'+p]`, A 밖 +0 |
| QK | 내장 공유 행렬 본문 `S[Q·QH, w]` FP32 |
| 확률 | `native_softmax::emit_dense_probabilities`: slice t에 token t의 head별 자기 KV block, FMA·Clip `bf16(s·weight + offset)`, max·지수 합·나눗셈 Main, P row로 transfer |
| 균일 | enabled 위치 0개인 token: 자기 block이 BF16(1/A)인 `[QH, w]` block을 SCM에 한 번 만들고 token마다 복사 하나 |
| PV | 내장 공유 행렬 본문(K 64·128·256 compiled, 그 밖은 runtime K) BF16 출력 |

FMA는 finite score마다 source의 rounding 지점을 지킨다: `bf16(s·scale)`, floor 위치는 floor. 위치 A..A'의 key row가 stage에 남은 byte이면 무한·NaN score가 그 token의 확률 전체를 가져간다: random workspace에서 A' > A인 모든 호출이 source와 전 원소가 달랐고(c48 43008/43008), +0 row 뒤에는 zero workspace와 같다(`benchmarks/rngd-attention-repeat-20261003T060555`, `-065620`).

Decode row(prefix A − 1, Q 1) µs, tensor unit / row 경로: A 33 71/52, 49 73/83, 64 72/78, 86 88/126, 101 92/148, 128 93/135, 200 132/1643; A' 32 배수(query row 8 미만) 뒤 86·96 위치 84 µs. random 입력의 출력은 source와 같다. Gateway 85 token 요청에서 A 86..101 decode가 이 경로를 타면 둘째 token의 공식 정확 동률(' [' = ' Neighbor')이 한 BF16 step 기울어 다른 token이 된다(row 경로는 공식 선택): 128 위치 미만 decode는 source 산술 그대로인 row 경로다.

## Hardware (14/2 head, H 64, npu:0:0-3)

| 위치 A | dense µs | row 경로 µs |
|---|---|---|
| 17 | 69 | 230 |
| 48 | 92 | 1213 |
| 61 | 104 | 1852 |
| 85 | 187 | 4515 |
| 128 | 225 | 17651 |
| 200 | 605 | 81353 |
| 256 | 732 | |

gather 호출 48·85·128·200·256 위치: 99·195·235·611·746 µs. 128 위치 분해: key 16, mask 37, value 26, QK 50, 확률 64, PV 28 µs. A' = 96·224의 확률 본문은 78·393 µs, 128·256은 51·213 µs다(64 위치 배수가 256 B fragment). numpy source 산술 대비 128 위치까지 1 ulp 차이 원소 ≤ 15개(gather 128은 26개), 200·256 위치는 BF16 확률 반올림 경계에서 갈린 확률 몇 개가 73–114 원소를 바꾼다. 수치: `benchmarks/rngd-attention-dense-20261003T040607`, A' 32 배수 `-030740`, row 경로 `-004702`·`-023004`.

확률 본문의 chunk descriptor 영역은 pair Main 사본(`ER_PAIR`) 아래 `ER_DESCRIPTORS + 512`다; 두 영역이 겹치면 본문이 TUC status 37로 멈춘다(`benchmarks/rngd-slice-transfers-20261003T021514`).

```sh
rg -n 'fn dense_|const DENSE|const PADDED|const PRODUCT' contrib/polytime-fxb-compiler/src/device_separate_attention.rs
rg -n 'pub fn emit_dense_probabilities|pub fn transfer_descriptor' contrib/polytime-fxb-compiler/src/native_softmax.rs
```
