# 자체 attention leaf 본문

`contrib/polytime-fxb-compiler/src/device_separate_attention.rs`는 Qwen `serving.rs`의 `attention_separate`·`scatter_key_value` record를 PE AArch64·ASIMD 본문으로 대체한다. marked closure마다 이름 끝 식별자와 I64 인자 수 15·9로 record를 고른다.

| 항목 | 규칙 |
|---|---|
| 인자 | R0..R13 register, R14 spill block의 query heads·KV heads·head width·scale bits |
| 조건 | G=query/KV heads ∈ [1,8], head width는 64 이하 8의 배수, 그 밖은 status 1 |
| SCM window | batch의 current K·V row 각 16 KiB; 연속 token의 mask row·query row run 각 32 KiB를 copy 하나로 채운다 |
| 순서 | batch → token → KV head, mask scan은 token당 1회 |
| SCM staging | enabled 배열 뒤 `LOCAL_WORK` 잔여 영역: batch의 K·V gather row, token의 cache key span·value span을 32 B 정렬 상위 구간 DMA 하나씩으로 옮기고 list 주소를 사본으로 바꾼다 |

Mask byte가 1이고 두 gather index가 0 이상인 위치가 enabled 위치다. Query head는 FP32 lane을 차지하고 lane마다 source 순서를 따른다: column 순서 QK, scale, BF16 score, max, 지수, 위치 순서 합, BF16 확률, 위치 순서 PV, BF16 결과. 지수는 `native_core::exp8`(2^n·p(r), 7차 Taylor, 두 단계 scale)이 두 lane vector에 번갈아 계산하고, double 기준값과 1 ulp 안에서 일치한다.

Enabled 위치가 0인 row는 BF16(1/A) 균일 row를 (batch, KV head)당 1회 계산하고, current V row를 16 KiB chunk로 SCM에 옮겨 더한다. window 범위의 current row는 scan이 SCM 사본 주소를 기록한다. output 범위와 겹치는 current row는 제자리에서 읽는다.

QK는 enabled 위치 둘을 한 pass에서 계산한다: 두 위치의 누산 사슬이 query column load를 함께 쓰고, 위치마다 column 순서를 지킨다. QK·PV 곱과 합은 lane별 fused multiply-add(`fmla` by element) 한 번으로 반올림한다.

decode(B=128 중 고유 row 2, A=128, 49 cache 위치) 본문은 staging으로 444 → 107 µs다: core의 HBM load(32 B당 300 ns)로 읽던 gather index·K·V row가 SCM에 놓인다. A≤128 bucket의 단일 sequence prefill은 [DENSE_PREFILL.md](DENSE_PREFILL.md)의 dense path가 맡고, 이 본문은 decode와 큰 bucket을 맡는다.

```sh
rg -n 'fn emit_attention|fn scan|fn keyed|fn uniform|fn stage_windows|fn stage_rows|fn stage_gathers|fn stage_cache' contrib/polytime-fxb-compiler/src/device_separate_attention.rs
```
