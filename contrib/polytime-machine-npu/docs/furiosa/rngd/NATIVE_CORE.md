# PE 코어 SIMD 본문

`contrib/polytime-fxb-compiler/src/native_core.rs`는 source leaf record를 lead PE 코어(Cortex-A55, MIDR `0x412fd050`, ISAR1 `0x100001`: BF16 필드 0)의 Advanced SIMD 본문으로 대체한다. layout `core_elementwise`(기본 true)가 `descriptor.rs`의 배치를 켠다.

| source leaf | 본문 | 값 |
|---|---|---|
| `mul_bf16`, `add_f32_bf16_to_bf16`, `mul_f32_to_bf16` | `emit_elementwise` | bf16(a·b), bf16(a+b) |
| `scale_f32`, `scale_bf16` | `ScaleF32`, `ScaleBf16` | a·s, bf16(a·s) |
| `transform_pairs` | `emit_pairwise` | pair마다 곱 두 개와 합을 따로 반올림 |
| `project_f32` | `emit_matrix_vector` | row마다 FP32 누산기 하나가 column 순서로 더한다 |
| 6인자 `rms_norm_rows` | `emit_rms_norm_rows` (`NormLeaves`) | 8 lane 제곱합 RMSNorm row 묶음 |

곱과 합은 IEEE FP32 lane 연산이고 BF16 결과는 round-to-nearest-even(`and`·`usra #16`·`addhn`, 8 lane에 6 명령)이다. 지수 `exp8`은 2^n·p(r)(7차 Taylor)이고 double 기준값과 1 ulp 안에서 일치한다.

6인자 `rms_norm_rows`는 네 row를 lane에 나눠 column 순서 제곱합(source의 `sum += x*x`)을 TRN 전치로 한 번에 누산하고, `1/sqrt(sum/width + eps)`, `bf16(x·inverse)`, `bf16(y·gamma)`를 두 row씩 계산한다. 구간 인자 두 개를 더 받는 Qwen serving `rms_norm_rows`는 `emit_rms_norm_ranged`가 계산한다([LTW_RUNTIME.md](LTW_RUNTIME.md)). 구간 수와 구간 폭이 4의 배수이면 `ranged_lanes`가 구간 넷을 lane 넷에 둔다: 8열이 남고 묶음 pointer와 구간 byte가 16 B 정렬이면 구간마다 `ldr q`, TRN `.8h`·`.4s`, SHLL·SHLL2로 열 vector 여덟을 만들고(묶음 둘을 엇갈림), 나머지는 4열을 `ldr d`로 읽어 4×4 TRN 전치한다. lane마다 자기 구간 순서(column 순서 또는 4열 block `(s0+s3)+(s1+s2)`)로 더하고, BF16 제곱은 FP32에서 정확하므로 column 순서 합은 FMLA 하나가 곱·합 반올림과 같은 값을 낸다. 묶음마다 자기와 다음 묶음의 줄을 PRFM으로 미리 불러온다. 여러 row 구간 본문의 core 역수 run은 28 row 묶음당 25.9 µs이고 원소당 명령 약 하나다(전치·확장이 절반). row 묶음의 구간 합은 frame에 두고 row마다 `합/width + eps/구간 수`를 구간 순서로 접는다. scale pass는 16열을 두 갈래로 엇갈려 계산한다. 나머지 형상은 scalar 구간 합을 쓴다. `emit_rms_inverse_runs`는 같은 합 경로로 row마다 역수 256B FP32 run을 쓰고, 여러 row bucket의 scale pass는 vector unit이 맡는다([NATIVE_STREAM.md](NATIVE_STREAM.md)). `residual_norm_rows`는 O·down의 residual 합과 다음 RMSNorm을 같은 staging row 묶음에서 끝낸다.

HBM 피연산자는 4096원소 chunk로 SCM에 옮겨 계산한다. 256B 정렬 HBM 배열은 두 chunk 버퍼 set을 번갈아 써서 tensor DMA의 chunk i+1 적재·chunk i−1 저장이 chunk i의 core 계산과 겹친다. 그 밖의 배치와 128원소 미만 나머지는 동기 `native_copy` chunk 경로를 쓴다. 본문은 v0..v7, v16..v31만 쓰고 v8..v15는 호출자 값을 유지한다.

## 코어 접근 계측 (25 MHz CNTVCT)

| 동작 | 값 |
|---|---|
| `native_copy` HBM→SCM 8 / 32 KiB, SCM→HBM 8 KiB | 2.51 / 4.40 / 1.44 µs |
| `DC CIVAC` / `DC IVAC` 8 KiB | 0.34 / 0.36 µs; 48 KiB의 줄당 2.4–3.5 ns, 줄 하나 store 8개 5.6 ns (`benchmarks/rngd-pe-cache-lines-20261003T051641`) |
| SCM 줄 채움 | 약 20 ns, `prfm` 512B 앞이 겹친다 |

구간 RMSNorm 한 호출: prefill mid 24 row 180 → 65 µs, decode 1 row 8.0 → 3.1 µs.

```sh
rg -n 'pub fn emit_elementwise|fn pipeline|pub fn emit_rms_norm_rows|fn ranged_lanes|pub fn exp8|fn narrow8' contrib/polytime-fxb-compiler/src/native_core.rs
```
