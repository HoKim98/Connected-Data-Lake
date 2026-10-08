# GPT-OSS gateway 배치

`wasm-direct gateway`는 GPT guest `.poly`(`examples/ai-inference/gpt-oss-120b/guest`)와 그것이 읽는 checkpoint만으로 stage·카드 배치를 만든다. 칩 수·카드 위치·port는 warm-up 관측과 polylogy 조사에서 나온다.

## Guest 호출

| 호출      | 형식                                                                                                                                                                                          |
| --------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| first·mid | `first_tokenwise_rows`·`mid_tokenwise_moe_rows`: 새 K·V 행 [T, 512]을 출력하고 cache는 attention stage가 쓴다; mid는 mixture workspace(word 30)와 projection workspace(word 24)를 따로 받는다 |
| rotary    | guest가 step의 position 행을 모은 표 [T, 32, 2, 2]와 상대 position 0..T                                                                                                                       |
| prefill   | `prefill_attention`·`prefill_window_attention`(word 16 = window): stage가 causal mask [T, T]를 쓰고 K·V 행을 cache에 scatter한 뒤 attend                                                      |
| decode    | `decode_attention`(word 12 = A): K·V 행 scatter 뒤 gather [A]·mask [1, A]                                                                                                                     |
| last      | 마지막 행 하나(attended·hidden 마지막 행 주소, T = 1)로 logits [V]                                                                                                                            |
| greedy    | `greedy_sample`은 모든 token score를 읽고 허용 token을 고른다                                                                                                                                 |

## Trace·stage (`compiler/trace.rs`, `offload/classes.rs`)

| 항목             | 규칙                                                                                                                                           |
| ---------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| MXFP4 projection | `native_mxfp4::find_projects` 레코드를 범위(입력 행, pitch 행 code·exponent, 표 16 KiB, FP32 출력)로 대신하고, reference는 source 순서 FP32 합 |
| BF16 출력 곱     | MXFP4 이미지는 `native_gpt_rows::find_matmul_bf16` 레코드도 contraction leaf                                                                   |
| 파일 상수        | 한 file tensor를 여러 word로 읽는 묶음(gate/up 교차 행)도 Constant port                                                                        |
| stage key        | MXFP4 projection을 가진 이미지의 stage는 `moe`·`mxfp4`·`rows`·`attention`(`max_columns` = class 상한)                                          |
| runtime word     | first·mid T, decode A가 class 8개; last·greedy는 정확 bucket                                                                                   |

카드 배치는 [GATEWAY_CARDS](GATEWAY_CARDS.md)에 있다.
