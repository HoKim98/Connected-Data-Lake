# PolyASM: 원자적 카운터

```sh
just example polyasm-atomic
```

인자를 생략하면 기본 예제를 실행합니다. 옵션은 `--help`로 확인합니다.

[전체 예제](guest/src/lib.rs)는 카운터에 1을 더하고 `fetch_add`가 읽은 값을 반환하는 함수 하나입니다.

## 1. 카운터 타입 선택하기

```rust
use core::sync::atomic::{AtomicU64, Ordering};
```

`AtomicU64`는 여러 실행 주체가 같은 64비트 값을 갱신할 때 사용합니다.

## 2. 증가시키기

```rust
pub fn increment(counter: &AtomicU64) -> u64 {
    counter.fetch_add(1, Ordering::SeqCst)
}
```

초기값이 `41`이면 반환값은 `41`, 카운터에 남는 값은 `42`입니다. `u64::MAX` 다음 값은 `0`으로 순환합니다. `SeqCst`는 순차 일관성을 요청합니다. 타깃의 원자적 연산으로 변환하는 일은 컴파일러와 machine이 맡습니다.

## 3. PolyASM 진입점

```rust
pub fn polyasm_entry(counter: &AtomicU64) -> u64 {
    increment(counter)
}
```

`polyasm_entry`는 같은 카운터를 `increment`에 전달합니다. 실행할 machine은 polytime placement가 고릅니다.

## 4. PolyASM으로 컴파일하기

```sh
cargo run -p wasm-direct-example-polyasm-examples -- atomic \
  --toolchain polyasm-stage1-llvm --backend llvm
```

산출물은 `target/polyasm-examples/wasm_direct_example_polyasm_atomic_guest.poly`입니다.

## Rust runner

```sh
cargo run -p wasm-direct-example-polyasm-atomic
```

runner는 초기값 `0`의 카운터에 1을 더하고 `fetch_add`가 읽은 값을 기록합니다. 첫 인자 또는 `EXAMPLE_COUNTER`가 초기값을 정합니다.
