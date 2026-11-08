# Gateway CPU 경로 레지스터 규약

Gateway는 힌트 callee를 포함한 모든 함수를 machine-host AOT lane의 CPU 본문으로도 실행한다. 이 경로의 정확성은 frontend와 AOT lane이 같은 호출 규약을 따르는 데서 나온다.

| 레지스터      | 호출 너머의 값            | 정의 위치                                            |
| ------------- | ------------------------- | ---------------------------------------------------- |
| x0..x14       | 인자 창, 호출이 바꾼다    | `polyasm_format::consts::INTEGER_ARGUMENT_REGISTERS` |
| x16..x29, x31 | 보존 뱅크, 호출자 값 유지 | `polyasm_format::saved`                              |

- machine-host lane은 레지스터 파일 한 영역을 모든 body가 공유하므로 callee 쓰기 범위 밖의 휘발 레지스터가 호출자 값을 유지한다. 호출 너머 값은 frontend가 보존 뱅크나 frame slot에 둔다.
- `polytime-frontend-llvm/src/lower.rs`는 호출 너머에서 읽는 정수 값을 보존 뱅크(`seat_across`, `take_banked`)에, 실수·벡터 값을 frame slot(`frame_seat`)에 둔다. Qwen guest bitcode(tokenizer 포함)의 1525개 body 중 47개가 이 규칙으로 보존 뱅크 좌석을 받는다.

## 휘발 좌석의 성질

| 항목            | 내용                                                                                                                |
| --------------- | ------------------------------------------------------------------------------------------------------------------- |
| 좌석            | 한 호출의 답을 휘발 레지스터(x0..x15)에 두고 다음 호출 너머에서 읽는 좌석                                           |
| `lower.rs` 좌석 | 같은 값을 보존 뱅크 x29에 둔다                                                                                      |
| abi.rs:501 경고 | gateway가 HTTP work 인자 layout을 u32 질의·u64 수신 순서로 다루며 모든 lane 실행에서 내는 경고이고, trap과 독립이다 |

피연산자 register 축출 규칙(`select` 조건)은 [GATEWAY_STAGE_ROWS.md](GATEWAY_STAGE_ROWS.md)에 있다.

## CPU 전용 구성의 성질

- 고정 VM, 장치 claim 0개, 모든 호출 CPU 본문: HTTP 200, 첫 token `1` logprob −0.4825824201107025, 16 token `1, 2, 3, 4, 5, 6` = 공식 token id.
- 요청당 15.1 s(prefill 1 token), 19.8 s(16 token).
- 같은 guest의 x86 native cdylib과 top-5 logprob·token id가 bit 단위로 같다.
- 측정 스크립트 위치: `benchmarks/rngd-qwen-cpu-path-*`.
