# Polyverse 가운데 띠

```sh
just example polyverse-pulse
```

이 명령은 guest를 PolyASM으로 빌드하고 GUI 창을 엽니다. `--software --frames 3`은 소프트웨어 GPU에서 3프레임을 표시한 뒤 종료합니다.

이 예제는 화면 가운데가 가장 밝고 양쪽 끝은 0인 띠를 만듭니다. 전체 코드는 [guest/src/lib.rs](guest/src/lib.rs)에 있습니다. 좌표와 그 반대 좌표를 곱하고 4를 곱하면 조건문 없이 중앙의 최댓값 1을 얻습니다.

```rust
pub fn polyasm_entry(horizontal: f32) -> f32 {
    4.0 * horizontal * (1.0 - horizontal)
}
```

PolyASM 전용 자동 속성 검사는 이 함수의 GPU 경로 적합성을 컴파일할 때 판정합니다.

```rust
require_always::<Accelerator, arch::Gpu, _>(polyasm_entry);
```

## Rust runner

```sh
cargo run -p wasm-direct-example-polyverse-pulse
```
