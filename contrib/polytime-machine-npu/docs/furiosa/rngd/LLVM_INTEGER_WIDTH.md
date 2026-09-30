# LLVM 정수 폭과 비트 즉시값

2026-09-29. `polytime-frontend-llvm/src/lower.rs::folded`의 공통 하강 규약이다.
LLVM `i1 true`의 signed reading은−1이고 원래 bit pattern은1이다.
PolyASM32 비트 연산의 즉시값에는 원래 LLVM 폭의 bit pattern을 전달한다.
`And`, `Or`, `Xor`의 선언 폭이32보다 작으면 상수를 `(1<<bits)-1`로 마스킹한다.
여기서 bits는 `declared_bits`가 읽은 실제 LLVM 폭이다.
기계 저장 폭을 주는 `width`는 i1에8을 반환하므로 두 폭을 구별한다.

## 실제 실행에서 찾은 경계

Qwen HTTP가 모델 tokenizer를 만들며 regex Unicode range 정렬을 실행했다.
`small_sort_general_with_scratch`의 `(!left_nonempty) as usize`가 경계였다.
이전 native 명령은 `xor $0xffffffff,%r9d; movzbl %r9b,%r9d`였다.
false/true가255/254로 바뀌고 원소8B 포인터를2040/2032B 전진시켰다.
`panic_on_ord_violation`을 거쳐 `panic_fmt`의 UD2에 도달했다.
수정된 상수1은 부정 결과를0/1로 유지한다.
일반 Rust 모델·토크나이저 소스를 그대로 같은 컴파일러로 처리한다.

## 컴파일

```sh
env LLVM_SYS_211_PREFIX=/usr/lib/llvm-21 cargo build \
 -p polytime-frontend-llvm --bin polyasm-llvm-emit --features tracing
env CARGO_TARGET_DIR=/mnt/build/polytime-goal3-qwen/poly-target \
 CARGO_TARGET_POLYASM64_UNKNOWN_UNKNOWN_RUSTFLAGS='-Zcodegen-backend=llvm' \
 POLYASM_LLVM_EMITTER=/mnt/build/connected-data-lake/target/debug/polyasm-llvm-emit \
 cargo +polyasm-stage1-current rustc -Zbuild-std=core,alloc --locked \
 -p qwen2-5-0-5b-guest --no-default-features --features export \
 --target polyasm64-unknown-unknown --profile nostd -- -Csave-temps
```

저장한 `.rcgu.o` bitcode와 `qwen2_5_0_5b_guest.polyasm-bitcode/*.bc`로도 생성한다.
명령은 emitter에 `--llvm-entry 18qwen2_5_0_5b_guest13polyasm_entry`,
`--llvm-merge-functions=false`, `--output PATH`와 모든 bitcode 경로를 전달한다.
GPT는 같은 컴파일러에서 별도 출력 경로로 병렬 생성한다.

Qwen 갱신 제품은10,334,954B·1522개 record이며 대체 trap 본문은0개다.
