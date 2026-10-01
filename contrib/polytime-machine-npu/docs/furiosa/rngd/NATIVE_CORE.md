# PE 코어 SIMD 본문

`contrib/polytime-fxb-compiler/src/native_core.rs`는 source leaf record를 lead PE 코어(Cortex-A55, MIDR `0x412fd050`, ISAR1 `0x100001`: BF16 필드 0)의 Advanced SIMD 본문으로 대체한다. layout `core_elementwise`(기본 true)가 `descriptor.rs`의 배치를 켠다.

| source leaf | 본문 | 값 |
|---|---|---|
| `mul_bf16`, `add_f32_bf16_to_bf16`, `mul_f32_to_bf16` | `emit_elementwise` | bf16(a·b), bf16(a+b) |
| `scale_f32`, `scale_bf16` | `ScaleF32`, `ScaleBf16` | a·s, bf16(a·s) |
| `transform_pairs` | `emit_pairwise` | pair마다 곱 두 개와 합을 따로 반올림 |
| `project_f32` | `emit_matrix_vector` | row마다 FP32 누산기 하나가 column 순서로 더한다 |
| `rms_norm_rows` | `emit_rms_norm_rows` (`NormLeaves`) | Qwen2 RMSNorm row 묶음 |

곱과 합은 IEEE FP32 lane 연산이고 BF16 결과는 round-to-nearest-even이다. BF16 narrowing은 `and`(LSB 0x10000)·`usra #16`·`addhn`(0x7fff)로 8 lane에 6 명령이다. 지수 `exp8`은 2^n·p(r)(7차 Taylor)을 두 vector에 번갈아 계산하고 double 기준값과 1 ulp 안에서 일치한다.

`rms_norm_rows`는 네 row를 lane에 나눠 column 순서 제곱합(source의 `sum += x*x`)을 TRN 전치로 한 번에 누산하고, `1/sqrt(sum/width + eps)`, `bf16(x·inverse)`, `bf16(y·gamma)`를 두 row씩 계산한다. Serving의 `residual_norm_rows`는 O·down의 residual 합과 다음 RMSNorm을 같은 staging row 묶음에서 끝낸다.

HBM 피연산자는 4096원소 chunk로 SCM에 옮겨 계산한다. 256B 정렬 HBM 배열은 두 chunk 버퍼 set을 번갈아 써서 tensor DMA의 다음 chunk 적재·이전 chunk 저장이 core 계산과 겹친다. 그 밖의 배치와 128원소 미만 나머지는 동기 `native_copy` chunk 경로를 쓴다. 본문은 v0..v7, v16..v31만 쓰고 v8..v15는 호출자 값을 유지한다.

## 코어 접근 계측 (25 MHz CNTVCT)

| 동작 | 값 |
|---|---|
| `native_copy` HBM→SCM 8 / 32 KiB, SCM→HBM 8 KiB | 2.51 / 4.40 / 1.44 µs |
| `DC CIVAC` / `DC IVAC` 8 KiB | 0.34 / 0.36 µs |
| SCM 줄 채움 | 약 20 ns, `prfm` 512B 앞이 겹친다 |

mid stage 한 번(49 row): SiLU×up `mul_bf16` 633 µs, `rms_norm_rows` 8회 400 µs, `transform_pairs` 98회 170 µs.

```sh
rg -n 'pub fn emit_elementwise|fn pipeline|pub fn emit_rms_norm_rows|fn scale_rows|pub fn exp8|fn narrow8' contrib/polytime-fxb-compiler/src/native_core.rs
```
