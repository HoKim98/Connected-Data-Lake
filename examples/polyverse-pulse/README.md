# Polyverse 가운데 띠

```sh
just example polyverse-pulse
```

이 명령은 guest를 빌드하고 GUI 창을 엽니다. `--software --frames 3`으로 소프트웨어 GPU에서 3프레임을 표시한 뒤 종료할 수 있습니다.


이 예제는 화면 가운데가 가장 밝고 양쪽 끝은 0인 띠를 만듭니다. 전체
코드는 [guest/src/lib.rs](guest/src/lib.rs)에 있습니다.

좌표와 그 반대 좌표를 곱하고 4를 곱하면, 조건문 없이 중앙의 최댓값 1을
얻습니다.

```rust
pub fn polyasm_entry(horizontal: f32) -> f32 {
    4.0 * horizontal * (1.0 - horizontal)
}
```

PolyASM 전용 자동 속성 검사는 이 함수가 GPU 경로에 놓일 수 있음을
컴파일할 때 증명합니다.

```rust
require_always::<Accelerator, arch::Gpu, _>(polyasm_entry);
```

PolyASM 컴파일, WGSL 변환, wgpu 실행과 257개 입력의 결과 비교를 한 번에
수행합니다.

```sh
cargo test -p polyasm-examples --features std,compiler-tests --test shaders
```

## Rust runner

```sh
cargo run -p polyverse-pulse-runner -- 0.5
```
