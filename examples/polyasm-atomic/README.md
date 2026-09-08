# PolyASM FPGA: 원자적 카운터

[전체 예제](guest/src/lib.rs)는 카운터를 1 증가시키고 이전 값을 반환하는 함수 하나입니다.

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

초기값이 `41`이면 반환값은 `41`, 카운터에 남는 값은 `42`입니다. `SeqCst`는 순차 일관성을 요청합니다. 타겟의 원자적 연산으로 변환하는 일은 컴파일러와 machine이 맡습니다.

## 3. PolyASM 진입점과 증명

`polyasm_entry`도 같은 순차 일관 atomic add intrinsic을 한 번 실행합니다. 다음 줄은 공개 `increment` 함수 자체가 `Always<Verilog, arch::Fpga>`를 만족하지 않으면 컴파일을 거부합니다.

```rust
require_always::<Verilog, arch::Fpga, _>(increment);
```

증명은 타입 표식이 아니라 PolyASM 컴파일러가 함수의 정규화된 동작을 검사한 결과입니다.

## 4. 결과 확인하기

```sh
cargo test --locked --offline \
  -p polyasm-examples --all-features --test programs atomic_counter
```

초기값 `0`, `41`, `u64::MAX`를 검사합니다. 마지막 경우 다음 값은 `0`으로 순환합니다.

## 5. PolyASM으로 컴파일하기

```sh
cargo run -p polyasm-examples --features std -- atomic \
  --toolchain polyasm-stage1 --backend cranelift
```

산출물은 `target/polyasm-examples/polyasm_atomic_example.poly`입니다.

## 6. 실제 FPGA 회로 경계 확인하기

```sh
cargo test --locked --offline \
  -p polytime-machine-verilog --test atomic
```

이 시험은 모든 atomic opcode의 값과 메모리 결과를 자체 에뮬레이터에서 확인하고, 등록된 FPGA 보드별 Verilog simulation과 합성 경로도 검사합니다.

실제 함수는 LLVM과 Cranelift 양쪽에서 PolyASM으로 컴파일되며, 공개 `wasm-direct` Verilog 실행 시험은 초기 레지스터와 빌린 메모리를 함께 전달해 결과를 확인합니다.
