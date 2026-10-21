# 선택과 정수 합의 rewrite

`contrib/polytime-machine-npu/src/compiler/lower/rngd/replay.rs`의 `schedule` index rewrite(`taken`) 가운데 MoE routing이 쓰는 정수 합, 좌표·위치 `Compact`, 원소별 take다.

- `Fill`·상수 대입 `Scatter`만 쓰는 정수의 `Reduce` 합이 2^24 미만이면 FP32 `Convert`, FP32 `Reduce`, 정수 출력으로의 `Convert` 하나가 된다(`integer_sums`; I64 원소는 하위 word와 부호 word를 함께 쓴다). 그 정수와 FP32가 정확히 담는 상수의 `MapBinary` 비교(Eq부터 Ge까지)는 같은 원소 자리의 FP32 합을 읽는다(`compared`): 읽는 row가 0개가 된 정수 출력의 `Convert`는 `dead_rows`가 걷어 낸다.
- 좌표·위치 `Compact`(원소 8192 이하)는 `MapBinary` Ne, Bool8→FP32 `Convert`, `Scan` 합, `count − 1`과 용량 상한, `Select`(나머지는 예비 행), I32 `Convert`, 상수 좌표 `Scatter` take(용량+1 행 표), 표 앞 행 `Convert`, 마지막 count가 된다(`compactions`). 뒤의 guard가 count를 c로 잡고 그 사이에 count를 쓰는 row가 없으면, c = 1은 truth와 좌표 표(행 0은 1, 행 1 + w는 원소의 좌표 w)의 곱 하나와 행마다 `Reduce` Sum 하나가 출력 첫 행과 count가 되고, c가 2..=`RANKED_COUNT`(16)이면 `Scan` 합이 r + 1인 표시와 선택된 좌표의 곱, 순위마다 `Reduce` Sum 하나가 출력 앞 c 행이 된다. 순위 rows는 좌표 곱을 `Scan` 앞에 두고, 원소마다 좌표가 하나(폭 1)이면 lane 축을 덜어 truth·좌표 곱과 순위 표시·곱이 각각 한 index 공간을 걷는 vector chain이 된다. truth의 Ne는 mask에서 원소 하나짜리 축을 덜고 읽어(`squeezed`) 뒤의 평평한 `Convert`와 chain 하나가 된다.
- 행마다 index 하나인 마지막 축의 원소별 `Gather`(float 표)·대입 `Scatter`(상수)는 축 위치와 index 하위 word의 `MapBinary` Eq 표시다: gather는 표시 원소·나머지 0의 `Select`와 행 `Reduce` Sum(항 하나), scatter는 원소의 32 bit word마다 제자리 `Select` 하나(표시에 그 word의 상수)이고, 표시는 dense로, 표는 word 단위로 싣는다(`elementwise_takes`; 표 전체 `Fill`이 쓴 word는 두고, 0의 정수 표 전체에 1을 대입하는 scatter는 표시의 `Convert` 하나가 원소 전체를 쓰고, 그 표를 통째로 읽는 float `Convert`는 표시를 읽는다: I64 one-hot).

상위 문서: [REPLAY_STAGES.md](REPLAY_STAGES.md).
