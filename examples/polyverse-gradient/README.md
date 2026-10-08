# Polyverse 그라데이션

```sh
just example polyverse-gradient
```

이 명령은 guest를 PolyASM으로 빌드하고 GUI 창을 엽니다. `--software --frames 3`은 소프트웨어 GPU에서 3프레임을 표시한 뒤 종료합니다.

이 예제는 가로 좌표 하나를 받아 왼쪽에서 오른쪽으로 부드럽게 밝아지는 셰이더 값을 계산합니다. 전체 코드는 [guest/src/lib.rs](guest/src/lib.rs)에 있습니다. 브라우저와 GPU에서 그대로 쓰도록 표준 라이브러리 없이 작성합니다.

```rust
#![no_std]
```

0부터 1까지의 가로 좌표를 제곱하면 어두운 영역이 조금 더 길게 이어지는 그라데이션이 됩니다.

```rust
pub fn polyasm_entry(horizontal: f32) -> f32 {
    horizontal * horizontal
}
```

PolyASM 타깃에서는 같은 함수의 GPU 가속기 적합성을 컴파일러가 판정합니다. 조건이 깨지면 실행 전에 컴파일이 실패합니다.

```rust
require_always::<Accelerator, arch::Gpu, _>(polyasm_entry);
```

## Rust runner

```sh
cargo run -p wasm-direct-example-polyverse-gradient
```
