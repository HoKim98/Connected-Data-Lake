# Polyverse: 색 채널에 이름 붙이기

```sh
just example polyverse-palette
# 소프트웨어 GPU로 3프레임만 표시:
just example polyverse-palette --software --frames 3
```

이 명령은 guest를 PolyASM으로 빌드하고 Polyverse GUI 창을 엽니다.

[lib.rs](guest/src/lib.rs)는 가로 위치로 RGBA 색을 계산합니다. 위치가 오른쪽으로 움직일수록 빨강과 파랑이 커지고 초록은 작아집니다.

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

채널마다 이름을 붙여 생성 시 값의 의미를 드러냅니다. 모든 필드는 `f32`이며 구조체는 `Copy`입니다.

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

색을 반환하는 함수 자체를 컴파일러가 판정합니다. LLVM과 Cranelift 모두 이 조건을 통과하며, 생성한 PolyASM은 네이티브 wgpu와 브라우저 WebGPU에서 같은 RGBA 픽셀을 만듭니다.

## 4. 화면에 표시하기

runner는 `wasm-direct run --gui --gui-color rgba`로 Polyverse 창을 엽니다. `run`을 `build`로 바꾸면 WGSL 파일을 만듭니다. LLVM 산출물은 `--gui-horizontal-register r1 --gui-vertical-register r2`도 지정합니다.

## Rust runner

```sh
cargo run -p wasm-direct-example-polyverse-palette
```
