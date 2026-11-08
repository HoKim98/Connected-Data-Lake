# 자체 attention leaf 본문

`contrib/polytime-machine-npu/src/compiler/device/source_attention/separate.rs`는 Qwen source의 `attention_separate`·`scatter_key_value` record를 PE AArch64·ASIMD 본문으로 대체한다. marked closure마다 `native_codegen/composite.rs`의 구조 규칙(`Composite::Attention`·`KeyValueScatter`)으로 record를 고른다.

- 인자: R0..R13 register, R14 spill block의 query heads·KV heads·head width·scale bits
- 조건: G=query/KV heads ∈ [1,8], head width는 64 이하 8의 배수, 그 밖의 인자는 status 1
- SCM window: batch의 입력 K·V row 각 16 KiB; 연속 token의 mask row·query row run 각 32 KiB를 copy 하나로 채운다
- 순서: batch → token → KV head, mask scan은 token당 1회
- SCM staging: enabled 배열 끝에서 시작하는 `LOCAL_WORK` 잔여 영역: batch의 K·V gather row; token의 cache key·value row는 한 slot run(오름차순·내림차순)이면 256 B 경계의 256 B 배수 상위 span을 256 B 경계 사본으로 DMA 하나씩 옮기고(256 B fragment, `tensor_scores` 모양의 run은 value span만), 그 밖의 slot 배치(반복·흩어진 slot)는 위치 순서의 연속 row에 모은다(모든 entry가 cache row, row 폭이 2의 거듭제곱): 첫 entry부터 key·value row가 한 row 간격으로 이어지는 32 entry 이상의 run은 key span·value span 사본 둘로 옮기고, 나머지 entry는 32 row씩 source-indirect transfer(`native_copy::emit_indexed_rows`)로 옮긴다(A=128, run 112 + 흩어진 16 entry: scan·cache 단계 15.9 µs, 전 entry indirect transfer 20.4 µs). list 주소는 사본을 가리킨다. tensor 점수·값 pass가 함께 도는 호출(`passes_in_place`: 위치 32..128, head 폭 64, KV ≤ 2, row 256 B, 모든 위치가 cache row)은 cache row를 제자리에서 읽는다: 한 오름차순 run은 value span도 cache에 두고, 32 entry 이상의 선두 run은 32 row 점수 slice 전체(`RunRows` entry)를 cache에 두고 그 뒤 entry만 모은다(k128 scan·cache 단계 11.7 µs)

Mask byte가 1이고 두 gather index가 0 이상인 위치가 enabled 위치다. Query head는 FP32 lane을 차지하고 lane마다 source 순서를 따른다: column 순서 QK, scale, BF16 score, max, 지수, 위치 순서 합, BF16 확률, 위치 순서 PV, BF16 결과. 지수는 `native_core::exp8`(2^n·p(r), 7차 Taylor, 두 단계 scale)이 두 lane vector에 번갈아 계산하고, double 기준값과 1 ulp 안에서 일치한다. 위치가 둘 이상 남으면 `exp_lanes`가 두 위치의 네 vector를 엇갈려 계산한다(KV head당 max·지수 3.42 µs). tensor unit 점곱의 scale·BF16 pass가 lane max를 위치 순서로 함께 만들고, 지수 pass가 enabled 위치의 분모를 위치 순서로 함께 더한다(masked 위치의 floor 항이 0과 다르면 분모는 list 순서 pass가 다시 만든다).

Enabled 위치가 0인 row는 BF16(1/A) 균일 row를 (batch, KV head)당 1회 계산하고, 입력 V row를 16 KiB chunk로 SCM에 옮겨 더한다. window 범위의 입력 row는 scan이 SCM 사본 주소를 기록한다. output 범위와 겹치는 입력 row는 제자리에서 읽는다.

QK는 head width가 16의 배수이면 enabled 위치 넷을, 남은 위치는 둘·하나를 한 pass에서 계산한다: 위치들의 누산 사슬(넷이면 8개)이 query column load를 함께 쓰고, 위치마다 column 순서를 지킨다. QK·PV 곱과 합은 lane별 fused multiply-add(`fmla` by element) 한 번으로 반올림한다. QK는 다음 query column 적재를, PV는 확률·value row와 다음 pair 주소 적재를 앞 위치의 곱과 겹친다. PV는 위치·8 column block당 18.4 ns(head 7개의 FMLA 14개)로 core의 FMLA 속도에 닿고, 다음 위치 적재를 둘째 register 묶음으로 앞당긴 loop도 같은 시간이다(`benchmarks/rngd-attention-decode-*`). cache staging이 SCM에 둔 value row는 PV가 그 자리에서 읽는다.

decode(B=128 중 고유 row 2, A=128, 49 cache 위치) 본문은 SCM staging 구성 107 µs, core HBM load(32 B당 300 ns) 구성 444 µs다. staging은 gather index·K·V row를 SCM에 둔다.

PV pass는 group head 수를 덮는 accumulator 쌍 4·7·8개 변형 하나를 돌리고 group 안 head의 곱만 계산한다. key와 value가 같은 gather row 주소를 쓰는 호출은 그 row를 한 번 옮기고 두 local이 사본을 가리킨다(`stage_gathers`).

## Tensor unit 점수 (`tensor_scores`)

decode attention role의 key `tensor_scores`(stage key, `descriptor.rs`)가 켜진 본문은 scan과 cache staging에 이어 token마다 query·key 곱을 TUC batch 하나로 얻는다. 조건은 enabled 위치 1..128, head width 64, KV head 2 이하, key row와 query row가 32 B 경계인 호출이다. list의 key row가 한 오름차순 row 간격이면 그 row에서, 한 내림차순 간격이면 마지막 entry의 row에서 바로 옮기고(출력 row는 마지막 위치부터 놓이고 반올림 단계가 거꾸로 읽는다), cache staging은 slot run의 key row를 제자리에 두고 run 밖의 배치를 위치 순서로 모은다. 그 밖의 SCM row는 core가 위치 순서로 frame에 모아 옮긴다. staging 밖 HBM row를 가리키는 호출은 core 곱을 쓴다.

| 단계    | 배치                                                                                                                                                                                                   |
| ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| slice   | KV head g의 위치 32j..32j+32가 lead PE slice `c·g + j`(c = ⌈n/32⌉)에 간다                                                                                                                              |
| channel | group query row(G×128 B)를 slice의 channel row 영역 `0x0`에 DMA로 복제한다: TRF가 16 channel row로 읽는다                                                                                              |
| input   | key row를 128 B fragment로 input 영역 `0x28000`에 싣는다(온전한 slice들과 마지막 부분 slice, transfer 둘)                                                                                              |
| DPE     | stationary Main(K 64, row 32, FP32 Commit)과 TRF image(`native_matmul::stationary_pass_images`)를 LOADSFR하고 TRF·DPE EXEC에 이어 Commit row(64 B: channel 0..8, 8..16)를 frame 출력 영역에 gather한다 |
| core    | 위치마다 channel 0..8에 scale과 BF16 반올림을 적용해 score row(32 B)를 쓰고, group 밖 lane에 +0을 쓴다(그 channel row는 slice의 다른 자료를 읽는다)                                                    |
| tag     | batch의 transfer 넷은 전용 DMA tag 24..27을 쓰고, 각 WAIT는 이 batch의 transfer 완료에 묶인다                                                                                                          |

DPE는 16 곱 root를 K 순서 FP32로 더하고 score를 BF16으로 반올림한다. 단일 본문(14/2 head)의 출력 896 원소는 source 산술과 모두 같다. group 밖 lane의 +0과 전용 tag 24..27이 serve token id를 공식 경로와 맞춘다.

| slot 배치 (`benchmarks/rngd-attention-scores-*`, `benchmarks/rngd-attention-decode-*`) | A: µs (batch µs)                                                                                  |
| -------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| 연속 오름차순                                                                          | 17: 27.2, 32: 35.2, 49: 44.8 (5.3), 96: 69.8 (5.2), 128: 86.4 (6.0); core 곱 129: 126.4 (QK 43.8) |
| 내림차순                                                                               | 49: 45.0, 96: 70.1, 128: 86.6                                                                     |
| run 둘                                                                                 | 49: 49.4, 86: 75.2                                                                                |
| prefill run에 이어 멀리 흩어진 decode slot                                             | 64: 56.6, 96: 78.9, 128: 98.6                                                                     |

serve(`benchmarks/rngd-qwen-stage-profile-*`, 48·80·110 token prompt)에서 decode attention은 A 48·80·112·128 bucket에 호출당 34.0·33.6·43.5·46.4 µs(값 prelude·tensor unit)이고, decode step의 prompt 길이별 증가분 대부분이 이 호출에서 온다. token id는 9개 prompt 중 8개가 공식과 같고 p92는 공식 logits의 정확한 동률 위치다. 고른 token의 공식 대비 log probability 차 평균은 0.0153이다.

## Tensor unit 값 곱 (`tensor_values`)

`tensor_scores` 본문의 decode row는 값 곱도 TUC batch 하나로 얻는다(stage key `tensor_values` false는 core 곱을 고른다). 조건: 점수 pass가 돈 호출, Prefix = A(모든 위치가 cache row), A ≥ 16, enabled 위치 n이 32..128, 32 B 경계 출력 row, masked 위치의 확률 +0. 그 밖의 호출과 만료된 device wait는 head를 처음부터 core 곱으로 돈다.

- 값 row: 256 B 경계에서 한 오름차순 간격(row 256 B)인 value row(또는 `RunRows` run과 그 뒤 모은 row, transfer 둘)는 lead slice 63으로 옮기고 vector unit transpose engine(route 12, 4 row × 16 column → 4 원소 entry)이 `Vᵀ[c][i]`(K' = 64·128 중 n을 담는 첫 폭, n..K'은 +0 row)를 쓴다. 그 밖의 16 B 경계 SCM row는 점수 batch 동안 core가 8×8 TRN으로 KV window에 쓴다
- 확률 row: head마다 scale·BF16 점수의 BF16 반쪽(`uzp2`)을 8×8 TRN으로 `P[g][h][i]`에 쓰고 column n..K'은 BF16 floor로 채운다(`score_rows`). 값 batch의 첫 DMA가 group g의 row 8개를 lead slice g의 `0x6_0000`으로 옮기고, `native_softmax`의 최댓값·지수 합·확률 Main(row 8, 위치 K', `decode_probability_images`)이 `bf16(exp(x − max)/sum)`을 제자리에 쓰며, 확률 row DMA는 그 slice에서 읽는다. floor 위치의 지수는 +0이다
- slice: KV head g의 column 16j..16j+16은 lead slice `4g + j`: `Vᵀ` row 16개가 channel row, P row 8개가 input row다
- DPE: stationary Main(K', row 8, BF16 Commit, `native_matmul::stationary_pass_images_as`)
- 출력: Commit row h < G(32 B)가 token 출력 row의 head g·G + h, column 16j..16j+16으로 DMA된다

DPE는 16 곱 root를 위치 순서 FP32로 더하고 BF16으로 반올림한다. 단일 본문의 출력 896 원소는 아래 모든 배치에서 source 산술과 같다(`benchmarks/rngd-attention-values-*`, core 곱 / 값 pass µs):

| slot 배치                  | 위치: µs                                                                         |
| -------------------------- | -------------------------------------------------------------------------------- |
| 연속 오름차순              | 49: 44.6/28.3, 64: 50.6/27.6, 96: 68.8/34.0, 128: 84.8/34.8                      |
| run 둘, 흩어진 decode slot | g86: 74.7/46.3, k64: 55.9/34.2, k96: 76.0/41.2, k112: 86.3/40.0, k128: 93.5/41.7 |
| 내림차순(core 전치)        | 96: 69.1/50.1                                                                    |

점수 batch가 끝나면 prelude batch(`value_prelude`)가 value row 이동·transpose와 전치 row의 channel row 이동·TRF 적재(context 1)를 맡고, core는 그 batch와 나란히 두 위치씩 엇갈린 scale·BF16 반올림 pass를 돈다. 값 batch는 점수 row 이동, 최댓값·지수 합·확률 Main, 확률 row 이동과 DPE를 돌고(k128 8.3 µs), core 전치 row는 값 batch가 channel row로 옮겨 TRF에 싣는다. 점수·값 batch의 빈 transfer(점수 slice, +0 row, 모은 row)는 빈 slot이고 그 WAIT는 바로 지난다.

decode row(batch 1, query 1, key·value 공용 gather list, 32 B 경계 mask·query row)는 gather list의 32 B cover·mask row·query row를 TUC batch 하나의 transfer 셋으로 SCM에 옮긴다(`stage_decode`).

## Tensor unit 경로

stage key `dense_attention`이 있으면 본문 앞의 `dense_dispatch`가 행렬 곱·slice 확률 경로를 고른다([ATTENTION_TENSOR_UNIT.md](ATTENTION_TENSOR_UNIT.md)).

```sh
rg -n 'fn emit_attention|fn scan|fn keyed|fn uniform|fn stage_windows|fn stage_rows|fn stage_gathers|fn stage_cache|fn dense_' contrib/polytime-machine-npu/src/compiler/device/source_attention/separate.rs
```
