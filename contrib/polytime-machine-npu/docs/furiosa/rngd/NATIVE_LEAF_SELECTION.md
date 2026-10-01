# 자체 elementwise·reduce·RoPE·argmax leaf 선택

`contrib/polytime-fxb-compiler/src/native_codegen/structure.rs`는 PolyASM record 하나를 dataflow 요약으로 읽고, `native_codegen/kernel.rs::kernels`가 요약에서 장치 kernel을 고른다. `find_binary_functions`·`find_silu_functions`·`find_scalar_array_functions`·`find_array_functions`·`find_reduction_functions`·`find_square_sum_functions`·`find_pairwise_functions`·`find_argmax_functions`·`find_array_comparison_functions`·`find_scalar_expression_functions`가 이 목록을 읽어 `descriptor.rs`에 callable을 넘긴다. 선택 기준은 계산 구조이고, register 배정·unroll 폭·나머지 루프·pointer/index induction·frame spill이 달라도 선택 결과는 같다.

## Dataflow 요약

| 요소 | 규칙 |
|---|---|
| 값 | 공유 node graph. 정수 연산은 폭 32/64, 64-bit 덧셈·상수 곱·shift는 affine 형태로 정규화 |
| 위치 | 정수·부동소수 register 32개씩, frame slot `(depth, offset)` |
| 루프 | 자연 루프와 중첩. 루프 counter `K`, induction = `init + step·K`, 나머지 carried 값은 header atom |
| 누산기 | header 값을 latch·exit·store가 읽는 carried 위치 |
| 합류 | 다른 값은 Merge node, 같은 값은 그대로 |
| store | 주소·값·루프·매 반복 실행 여부 |
| 호출 | 직선형 scalar callee는 caller register 위에서 실행. 최상위 호출 지점의 루프 callee는 인자 값으로 특수화 |
| 특수화 | 상수 분기 접기, 첫 반복에서 모든 경로가 나가는 루프는 1회 실행, 상수 `MemorySet` frame 채움, caller frame 쓰기 반환 |

ABI는 정수 인자를 정수 register 0부터, 부동소수 인자를 부동소수 register 0부터 차례로 싣는다. 호출은 R0..R15를 덮고 R16..R31을 보존한다. 부동소수 인자 k의 register file offset은 `Region::Floating.offset() + 8k`다.

## Kernel 규칙

| Kernel | 구조 |
|---|---|
| elementwise | 모든 store가 같은 출력 인자, 같은 값 형태. 값의 load는 store와 같은 원소 index. 한 루프가 `s·K + 0..s`를 조밀하게 덮음 |
| 길이 | 루프 탈출 조건이 읽는 정수 인자 가운데 배열 인자를 뺀 유일한 인자 |
| BF16 입력 | `from_bits(u32(load16) << 16)` |
| BF16 출력 | `((bits + 0x7fff) + ((bits >> 16) & 1)) >> 16`의 16-bit store |
| reduction | 누산기 chain `acc + t(x[i])` 또는 `select(acc < x[i], x[i], acc)`, 반환값은 중립 상수·누산기 exit·tail 원소 합 |
| argmax | 정수 누산기 chain `select(max < bf16(x[i]), i, best)`, 비교 index와 선택 index가 같은 원소 |
| pairwise | 중첩 루프 store 둘, `out[L] = x_L·c[4p] + x_R·c[4p+1]`, `out[R] = x_L·c[4p+2] + x_R·c[4p+3]`, `R − L = pairs`, `L = g·2·pairs + p` |
| reduced expression | 반환값이 reduction 결과·부동소수 인자·상수·정수 인자 FP32 변환의 scalar 식 |

## Qwen leaf 대응

| `serving.rs` leaf | Kernel | 장치 본문 |
|---|---|---|
| `add_f32_bf16_to_bf16` | Binary Add F32Bf16ToBf16 | `native_binary::emit_callable_format` |
| `mul_bf16` | Binary Mul Bf16 | 같음 |
| `mul_f32_to_bf16` | Binary Mul F32ToBf16 | 같음 |
| `silu_f32_to_bf16` | Binary SigmoidMul F32ToBf16, lhs = rhs | 같음 |
| `scale_f32` | Scalar Mul F32 | `native_binary::emit_scalar_callable_operation` |
| `subtract_f32` | Scalar Sub F32 | 같음 |
| `divide_f32_to_bf16` | Scalar Div F32ToBf16 | 같음 |
| `transform_pairs` | Pairwise | `native_pairwise::emit_callable` |
| `first_argmax` | Argmax | `native_argmax::emit_callable` |
| `exp_values` | Unary Exp | `native_vector::emit_vector_callable` |
| `max_values`·`sum_values` | Reduce Max·Sum | `native_reduce::emit_callable` |
| `square_sum` | Reduce Sum BF16 square | `native_reduce::emit_bf16_square_callable` |
| `rms_inverse` | reduced expression `1/sqrt(e + Σbf16(x)²/n)`, `project_f32` 특수화 | `native_scalar::emit_callable` + `ReducedPrologue` |
| `greater_f32` | scalar 비교 | `native_compare::emit_scalar_callable` |
| `reciprocal_sqrt`·`mean_offset` | scalar 식 | `native_scalar::emit_callable` |

Reduced expression 본문은 256-byte 경계에 reduction 본문과 식 본문을 차례로 싣는다. 부동소수 인자는 register 8+k로 옮기고, reduction 결과는 register 0, 정수 인자의 `ucvtf`·`scvtf` 결과는 register 1에 둔다. Reduction workspace는 식 workspace 뒤 256-byte 경계에서 시작한다.

`qwen2_5_0_5b_serving.poly`에서 kernel 20개가 선택되고, 장치 본문 25개가 생성되며, marked root 10개가 모두 `raw::aarch64_with_replacements`로 lowering된다. 같은 선택을 `qwen2_5_0_5b_guest.poly`에 적용하면 kernel 12개가 모두 serving leaf다.

## 이어지는 항목

- 하드웨어 수치는 통합 단계의 native EDF 실행이 측정한다.
- 장치 reduction은 네 값 tree 순서로 더하고, source는 원소 순서로 더한다. RMS 역수의 BF16 결과 일치는 Qwen 비교 실행이 판정한다.
- SigmoidMul의 BF16 출력은 Add 계열 cast 설정(`+0x100`, `+0x10d`)을 쓰고, Mul·Div는 `+0x1c2 = 0x16` cast를 쓴다.
- `project_with_bias`·`normalize`의 bias 덧셈과 row 복사는 stage 본문에 inline된 루프로 PE AArch64에서 실행된다.

```sh
rg -n 'fn summarize|fn run_loop|fn specialize|fn fill' contrib/polytime-fxb-compiler/src/native_codegen/structure.rs
rg -n 'fn elementwise|fn reduction|fn reduced_expression|fn argmax|fn pairwise' contrib/polytime-fxb-compiler/src/native_codegen/kernel.rs
```
