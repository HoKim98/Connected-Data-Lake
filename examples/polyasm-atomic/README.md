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

## 4. 작업으로 공개하기

```rust
#[export(namespace = "polyasm")]
pub async fn atomic() -> Result<u64> {
    require_always::<BoundedLoops, _>(polyasm_entry);
    Ok(polyasm_entry(&AtomicU64::new(black_box(41))))
}
```

`#[export]`는 `atomic`을 `polyasm/atomic` 작업으로 공개합니다. 작업은 초기값 `41`의 카운터를 진입점에 전달하고 진입점이 읽은 `41`을 반환합니다. `require_always`는 `polyasm_entry`를 이미지의 레코드로 남기고, 그 레코드의 모든 반복이 끝나는지 컴파일러에 묻습니다.

## 5. PolyASM으로 컴파일하기

```sh
cargo run -p wasm-direct-example-polyasm-examples -- atomic \
  --toolchain polyasm-stage1-llvm --backend llvm
```

산출물은 `target/polyasm-examples/wasm_direct_example_polyasm_atomic_guest.poly`입니다.

```sh
cargo run -p wasm-direct --release --no-default-features \
  --features dylib-polytime,tracing -- \
  run target/polyasm-examples/wasm_direct_example_polyasm_atomic_guest.poly
```

`wasm-direct`는 이미지의 `polyasm/atomic` 작업을 실행하고 `polyasm/atomic: 41`을 기록합니다.

## Rust runner

```sh
cargo run -p wasm-direct-example-polyasm-atomic
```

runner는 초기값 `0`의 카운터에 1을 더하고 `fetch_add`가 읽은 값을 기록합니다. 첫 인자 또는 `EXAMPLE_COUNTER`가 초기값을 정합니다.
