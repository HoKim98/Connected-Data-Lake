# Polyverse 부드러운 곡선

```sh
just example polyverse-curve
```

이 명령은 guest를 빌드하고 GUI 창을 엽니다. `--software --frames 3`으로 소프트웨어 GPU에서 3프레임을 표시한 뒤 종료할 수 있습니다.


이 예제는 양 끝에서 기울기가 0인 `smoothstep` 곡선을 계산합니다. 전체
코드는 [guest/src/lib.rs](guest/src/lib.rs)에 있습니다.

셰이더 입력 `horizontal`은 화면의 가로 좌표이며 0부터 1까지 변합니다.

```rust
pub fn polyasm_entry(horizontal: f32) -> f32 {
    horizontal * horizontal * (3.0 - 2.0 * horizontal)
}
```

곱셈과 뺄셈만 사용하므로 분기 없이 부드러운 색 전환을 만들 수 있습니다.
PolyASM 타깃에서는 함수의 GPU 가속 가능성을 소스에서 바로 증명합니다.

```rust
require_always::<Accelerator, arch::Gpu, _>(polyasm_entry);
```

이 증명은 주석이 아닙니다. 지원하지 않는 연산이 함수에 들어오면 컴파일이
실패합니다. 실제 PolyASM 산출물과 wgpu 계산 결과는 다음 명령으로 함께
검사합니다.

```sh
cargo test -p polyasm-examples --features std,compiler-tests --test shaders
```

## Rust runner

```sh
cargo run -p polyverse-curve-runner -- 0.5
```
