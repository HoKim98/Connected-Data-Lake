# Gateway CPU 경로 레지스터 계약

Gateway는 힌트 callee를 포함한 모든 함수를 LLVM AOT lane의 CPU 본문으로도 실행한다. 이 경로의 정확성은 frontend와 AOT lane이 같은 호출 규약을 따르는 데서 나온다.

| 레지스터 | 호출 너머의 값 | 근거 |
|---|---|---|
| x0..x14 | 인자 창, 호출이 바꾼다 | `polyasm_format::consts::INTEGER_ARGUMENT_REGISTERS` |
| x0·x1·f0 | callee의 답 | `flow.rs` 모듈 문서 |
| x0..x15, f0..f31 | 호출이 바꾼다 | `flow.rs::ANSWER_MASK`, `settle` |
| x16..x29, x31 | 보존 뱅크, 호출자 값 유지 | `polyasm_format::saved`, `flow.rs::PRESERVED_MASK` |

- `polytime-llvm-aot`는 레코드마다 SSA 함수를 만들고 호출 너머의 x0..x15를 callee 답으로 정의한다. 보존 뱅크는 호출자 SSA 값으로 남는다.
- machine-host lane은 레지스터 파일 한 영역을 모든 body가 공유하므로 callee 쓰기 범위 밖의 휘발 레지스터가 호출자 값을 유지한다. 두 lane의 답 차이는 호출 너머 값을 휘발 레지스터에 둔 frontend 좌석에서 생긴다.
- `polytime-frontend-llvm/src/lower.rs`는 호출 너머에서 읽는 정수 값을 보존 뱅크(`seat_across`, `take_banked`)에, 실수·벡터 값을 frame slot(`frame_seat`)에 둔다.

## 사례: tokenizer regex trap

| 항목 | 내용 |
|---|---|
| 증상 | 요청의 `regex_syntax::ast::parse::ParserI::parse_with_comments` → `core::str::slice_error_fail` → `core::panicking::panic_fmt`(record 831) → `polytime-llvm-aot trap kind 1 record 831 pc 2462963`, ud2로 SIGILL |
| 원인 좌석 | `parse_group`·`pop_group`에서 `Call1` 답의 x1을 휘발 x9·x11에 두고 `Call2` 너머에서 읽는 emitter 출력. AOT lane은 그 읽기에 호출이 바꾼 값을 주어 `&str` 길이가 깨진다 |
| 계약 좌석 | `lower.rs`는 같은 값을 보존 뱅크 x29에 둔다. 같은 bitcode의 1525개 body 중 47개가 이 규칙으로 보존 뱅크 좌석을 받는다 |
| abi.rs:501 경고 | gateway가 HTTP work의 인자 layout을 u32 질의·u64 수신 순서로 다루며 내는 경고다. 모든 lane 실행에 나오며 trap과 독립이다 |

피연산자 register 축출 사례(`select` 조건)는 [GATEWAY_STAGE_ROWS.md](GATEWAY_STAGE_ROWS.md)에 있다.

## 결과

- 고정 VM, CPU 전용 구성(장치 claim 0개), 모든 호출 CPU 본문: HTTP 200 5회, 첫 token `1` logprob −0.4825824201107025, 16 token `1, 2, 3, 4, 5, 6` = 공식 token id. 요청당 15.1 s(prefill 1 token), 19.8 s(16 token).
- 같은 guest의 x86 native cdylib과 top-5 logprob·token id가 bit 단위로 같다.
- 측정 스크립트: `benchmarks/rngd-qwen-cpu-path-*/reproduce.py`.
