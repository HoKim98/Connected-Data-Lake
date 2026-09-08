# Polyverse: 색 채널에 이름 붙이기

[lib.rs](guest/src/lib.rs)는 가로 위치로 RGBA 색을 계산합니다. 위치가 오른쪽으로
움직일수록 빨강과 파랑이 커지고 초록은 작아집니다.

## 1. 색을 구조체로 표현하기

```rust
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

색을 반환하는 함수 자체를 검사합니다. LLVM과 Cranelift에서 이 증명을 통과해
PolyASM 산출물을 생성했습니다. 구조체 반환 ABI와 shader 저장 명령을 연결하는
작업이 남아 있어 GPU 실행은 아직 완료되지 않았습니다. GPU 실행을 확인할 수
있는 예제는 [그라데이션](../polyverse-gradient/README.md)입니다.

```sh
cargo run -p polyasm-examples --features std -- palette \
  --toolchain polyasm-stage1 --backend cranelift
```
