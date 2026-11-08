# PE 코어 SIMD 본문

`contrib/polytime-machine-npu/src/compiler/native_core.rs`는 source leaf record를 lead PE 코어(Cortex-A55, MIDR `0x412fd050`, ISAR1 `0x100001`: BF16 필드 0)의 Advanced SIMD 본문으로 대체한다. layout `core_elementwise`(기본 true)가 `descriptor.rs`의 배치를 켠다.

| source leaf                                           | 본문                                | 값                                     |
| ----------------------------------------------------- | ----------------------------------- | -------------------------------------- |
| `mul_bf16`, `add_f32_bf16_to_bf16`, `mul_f32_to_bf16` | `emit_elementwise`                  | bf16(a·b), bf16(a+b)                   |
| `scale_f32`, `scale_bf16`                             | `ScaleF32`, `ScaleBf16`             | a·s, bf16(a·s)                         |
| `transform_pairs`                                     | `emit_pairwise`                     | pair마다 곱 둘·합을 각각 반올림        |
| `project_f32`                                         | `emit_matrix_vector`                | row당 FP32 누산기 하나, column 순서 합 |
| 6인자 `rms_norm_rows`                                 | `emit_rms_norm_rows` (`NormLeaves`) | 8 lane 제곱합 RMSNorm row 묶음         |

곱·합은 IEEE FP32 lane 연산이고 BF16 결과는 round-to-nearest-even(`and`·`usra #16`·`addhn`, 8 lane에 6 명령)이다. `exp8`은 2^n·p(r)(7차 Taylor)이고 double 기준값과 1 ulp 이내다.

## RMSNorm

6인자 `rms_norm_rows`는 네 row의 column 순서 제곱합(`sum += x*x`)을 TRN 전치로 누산하고 `1/sqrt(sum/width + eps)`, `bf16(x·inverse)`, `bf16(y·gamma)`를 두 row씩 계산한다. 구간 인자 둘을 더 받는 Qwen `rms_norm_rows`는 `emit_rms_norm_ranged`다([LTW_RUNTIME.md](LTW_RUNTIME.md)).

- `ranged_lanes`(구간 수·폭 4의 배수): 구간 넷이 lane 넷이다. 남은 열 ≥8, 16 B 정렬이면 `ldr q`·TRN `.8h`/`.4s`·SHLL/SHLL2로 열 vector 8개(묶음 둘 엇갈림), 나머지 4열은 `ldr d`·4×4 TRN이다. PRFM은 묶음 i·i+1 줄을 당긴다.
- lane 합 순서는 column 순서 또는 4열 block `(s0+s3)+(s1+s2)`다. BF16 제곱은 FP32에서 정확하므로 FMLA가 곱·합 반올림과 같은 값을 낸다.
- 구간 합은 frame에 두고 row마다 `합/width + eps/구간 수`를 구간 순서로 접는다. scale pass는 16열 두 갈래다. 그 밖의 형상은 scalar 구간 합이다.
- `emit_rms_inverse_runs`는 row마다 역수 256B FP32 run을 쓰고 scale pass는 vector unit이다([NATIVE_STREAM.md](NATIVE_STREAM.md)). 28 row 묶음당 25.9 µs, 원소당 명령 약 1개다.
- `residual_norm_rows`는 O·down의 residual 합과 다음 layer RMSNorm을 같은 staging row 묶음에서 끝낸다.

구간 RMSNorm 호출당 prefill mid 24 row 65 µs, decode 1 row 3.1 µs다.

HBM 피연산자는 4096원소 chunk로 SCM에서 계산한다. 256B 정렬 배열은 버퍼 set 둘을 교대해 chunk i+1 적재·i−1 저장이 chunk i 계산과 겹친다. 그 밖과 128원소 미만 나머지는 동기 `native_copy`다. 본문은 v0..v7, v16..v31을 쓰고 v8..v15는 호출자 값을 유지한다.

## 코어 접근 시간 (25 MHz CNTVCT, `benchmarks/rngd-pe-cache-lines-*`)

| 동작                                            | 값                                                               |
| ----------------------------------------------- | ---------------------------------------------------------------- |
| `native_copy` HBM→SCM 8 / 32 KiB, SCM→HBM 8 KiB | 2.51 / 4.40 / 1.44 µs                                            |
| `DC CIVAC` / `DC IVAC` 8 KiB                    | 0.34 / 0.36 µs; 48 KiB 줄당 2.4–3.5 ns, 줄 하나 store 8개 5.6 ns |
| SCM 줄 채움                                     | 약 20 ns, `prfm` 512B 앞이 겹친다                                |

```sh
rg -n 'fn (emit_elementwise|pipeline|emit_rms_norm_rows|ranged_lanes|exp8|narrow8)\b' contrib/polytime-machine-npu/src/compiler/native_core.rs
```
