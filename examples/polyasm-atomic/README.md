# PolyASM FPGA: 원자적 카운터

```sh
just example polyasm-atomic
```

추가 인자 없이 기본 예제를 실행합니다. 옵션은 `--help`로 확인합니다.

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

초기값이 `41`이면 반환값은 `41`, 카운터에 남는 값은 `42`입니다. `u64::MAX` 다음 값은 `0`으로 순환합니다. `SeqCst`는 순차 일관성을 요청합니다. 타깃의 원자적 연산으로 변환하는 일은 컴파일러와 machine이 맡습니다.

## 3. PolyASM 진입점과 속성 요구

`polyasm_entry`도 같은 순차 일관 atomic add intrinsic을 한 번 실행합니다. 다음 줄은 공개 `increment` 함수 자체에 `Always<Verilog, arch::Fpga>`를 요구하며, 조건이 깨지면 컴파일이 실패합니다.

```rust
require_always::<Verilog, arch::Fpga, _>(increment);
```

이 판정은 PolyASM 컴파일러가 함수의 정규화된 동작을 분석한 결과입니다.

## 4. PolyASM으로 컴파일하기

```sh
cargo run -p wasm-direct-example-polyasm-examples -- atomic \
  --toolchain polyasm-stage1 --backend cranelift
```

산출물은 `target/polyasm-examples/wasm_direct_example_polyasm_atomic_guest.poly`입니다.

## 5. FPGA 회로로 실행하기

`before.bin`은 주소 8에 little-endian `u64` 카운터를 둔 선형 메모리 이미지입니다.

```sh
wasm-direct build --machine verilog --machine-output counter.v counter.poly
wasm-direct run --machine verilog --machine-register r0=8 \
  --machine-memory before.bin --machine-memory-output after.bin counter.poly
wasm-direct bench --oneshot --machine verilog --machine-register r0=8 \
  --machine-memory before.bin --machine-perf PERF.csv counter.poly
```

Verilog machine은 자체 에뮬레이터, Icarus/Verilator 시뮬레이션과 Yosys 합성을 사용합니다. 물리 FPGA의 bitstream 생성과 보드 프로그래밍은 벤더 도구와 연결된 별도 machine 실행기가 맡습니다.

## Rust runner

```sh
cargo run -p wasm-direct-example-polyasm-atomic
```
