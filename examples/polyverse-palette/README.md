# Polyverse: 색 채널에 이름 붙이기

[lib.rs](guest/src/lib.rs)는 가로 위치로 RGBA 색을 계산합니다. 위치가 오른쪽으로
움직일수록 빨강과 파랑이 커지고 초록은 작아집니다.

## 1. 색을 구조체로 표현하기

```rust
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Color {
    pub red: f32,
    pub green: f32,
    pub blue: f32,
    pub alpha: f32,
}
```

채널마다 이름을 붙여 생성 시 값의 의미를 읽을 수 있습니다. 모든 필드는
`f32`이며 구조체는 `Copy`입니다.

## 2. 위치를 색으로 바꾸기

```rust
Color {
    red: horizontal,
    green: 1.0 - horizontal,
    blue: horizontal * horizontal,
    alpha: 1.0,
}
```

`horizontal`이 `0.5`이면 색은 빨강 `0.5`, 초록 `0.5`, 파랑 `0.25`, 알파 `1.0`입니다.

## 3. GPU 조건 요구하기

```rust
require_always::<Accelerator, arch::Gpu, _>(polyasm_entry);
```

색을 반환하는 함수 자체를 검사합니다. LLVM과 Cranelift 모두 이 증명을
통과하며, 생성한 PolyASM은 네이티브 wgpu와 브라우저 WebGPU에서 같은 RGBA
픽셀을 만듭니다.

## 4. 화면에 표시하기

```sh
cargo run -p polyasm-examples --features std -- palette \
  --toolchain polyasm-stage1 --backend cranelift \
  --output ${BUILD_ROOT}/polyverse-palette

cargo run -p wasm-direct --features tracing -- run \
  --gui --gui-color rgba ${BUILD_ROOT}/polyverse-palette/polyverse_palette_example.poly
```

`--gui`는 기본 GUI 엔진인 Polyverse 창을 엽니다. `--gui-engine polyverse`로도
선택할 수 있습니다. 먼저 WGSL 파일을 만들려면 위 명령의 `run`을 `build`로
바꾸면 됩니다. LLVM 산출물은 `--gui-horizontal-register r1
--gui-vertical-register r2`도 지정합니다.

[브라우저 검증 문서](../../examples/polyasm-examples/runner/README.md#브라우저-webgpu)에서
같은 함수를 WebGPU로 실행하고 실제 픽셀을 비교하는 방법을 따라 할 수 있습니다.

## Rust runner

```sh
cargo run -p polyverse-palette-runner -- 0.5
```
