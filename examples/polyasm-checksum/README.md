# PolyASM: 바이트 체크섬

```sh
just example polyasm-checksum
```

추가 인자 없이 기본 예제를 실행합니다. 옵션은 `--help`로 확인합니다.


[전체 예제](guest/src/lib.rs)는 버퍼의 바이트를 모두 더합니다. 통신 프로토콜의 체크섬이나 암호학적 해시는 아닙니다.

## 1. 버퍼 받기

```rust
pub fn checksum(bytes: &[u8]) -> u64
```

입력은 바이트 슬라이스, 결과는 64비트 합계입니다.

## 2. 차례로 더하기

```rust
bytes.iter().fold(0_u64, |sum, byte| {
    sum.wrapping_add(u64::from(*byte))
})
```

`fold`는 합계 `0`에서 시작하여 각 바이트를 더합니다. 빈 입력이면 `0`이 그대로 반환됩니다. `wrapping_add`는 합계가 64비트를 넘으면 순환하도록 정의합니다.

## 3. PolyASM 진입점과 증명

`polyasm_entry`는 같은 슬라이스를 그대로 `checksum`에 전달합니다. 다음 줄은 반복과 바이트 읽기를 포함한 `checksum` 함수 자체에 Wasm 타겟의 컴파일 시점 증명을 붙입니다.

```rust
require_always::<Wasm, arch::Wasm32, _>(checksum);
```

이 증명은 바이트 반복과 순환 덧셈의 Wasm 적합성을 보장합니다. 호출자가 제공하는 동적 버퍼 범위는 함수의 안전한 슬라이스 타입과 실행 machine이 함께 지킵니다.

## 4. 결과 확인하기

```sh
cargo test --locked --offline \
  -p polyasm-examples --all-features --test programs checksum_handles
```

빈 버퍼부터 `[0, 1, 127, 128, 255]` 전체까지 검사합니다. 전체 합계는 `511`입니다.

## 5. PolyASM으로 컴파일하기

```sh
cargo run -p polyasm-examples --features std -- checksum \
  --toolchain polyasm-stage1 --backend cranelift
```

산출물은 `target/polyasm-examples/polyasm_checksum_example.poly`입니다. 반복과 바이트 읽기를 PolyASM 명령으로 바꾸는 일은 툴체인이 담당합니다.

## Rust runner

```sh
cargo run -p polyasm-checksum-runner -- hello-world
```
