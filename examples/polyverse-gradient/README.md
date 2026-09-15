# Polyverse 그라데이션

```sh
just example polyverse-gradient
```

이 명령은 guest를 빌드하고 GUI 창을 엽니다. `--software --frames 3`으로 소프트웨어 GPU에서 3프레임을 표시한 뒤 종료할 수 있습니다.


이 예제는 가로 좌표 하나를 받아 왼쪽에서 오른쪽으로 부드럽게 밝아지는
셰이더 값을 계산합니다. 전체 코드는 [guest/src/lib.rs](guest/src/lib.rs)에
있습니다.

먼저 브라우저와 GPU에서도 그대로 쓸 수 있도록 표준 라이브러리 없이
작성합니다.

```rust
#![no_std]
```

0부터 1까지의 가로 좌표를 제곱하면 어두운 영역이 조금 더 길게 이어지는
그라데이션이 됩니다.

```rust
pub fn polyasm_entry(horizontal: f32) -> f32 {
    horizontal * horizontal
}
```

PolyASM 타깃에서는 같은 함수가 GPU 가속기에 안전한지 컴파일러가
확인합니다. 조건이 깨지면 실행 전에 컴파일이 실패합니다.

```rust
require_always::<Accelerator, arch::Gpu, _>(polyasm_entry);
```

Rust → PolyASM → WGSL → 실제 wgpu 실행까지 확인하려면 소프트웨어 Vulkan
어댑터와 PolyASM 툴체인을 준비한 뒤 실행합니다. 이 검사는 같은 함수를
일반 Rust에서도 계산하여 GPU 결과와 비교합니다.

```sh
cargo test -p polyasm-examples --features std,compiler-tests --test shaders
```

## Rust runner

```sh
cargo run -p polyverse-gradient-runner -- 0.5
```
