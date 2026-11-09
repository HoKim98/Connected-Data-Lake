# Polyverse: 색 채널에 이름 붙이기

```sh
just example polyverse-palette
# 소프트웨어 그래픽 어댑터로 3프레임 표시:
just example polyverse-palette --software --frames 3
```

이 명령은 guest를 PolyASM으로 빌드하고 Polyverse GUI 창을 엽니다.

[lib.rs](guest/src/lib.rs)는 가로 위치로 RGBA 색을 계산합니다. 위치가 오른쪽으로 움직일수록 빨강과 파랑이 커지고 초록은 작아집니다.

## 1. 색을 구조체로 표현하기

```rust
#[derive(Copy, Clone)]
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

## 3. 작업으로 공개하기

```rust
#[export(namespace = "polyverse")]
pub async fn palette() -> Result<()> {
    require_always::<BoundedLoops, _>(polyasm_entry);
    black_box(polyasm_entry(black_box(0.5)));
    Ok(())
}
```

`#[export]`는 `palette`를 `polyverse/palette` 작업으로 공개하고, 작업은 가운데 열 `0.5`를 셰이딩합니다. `require_always`는 `polyasm_entry`를 이미지의 레코드로 남기고, 그 레코드의 모든 반복이 끝나는지 컴파일러에 묻습니다.

## 4. 화면에 표시하기

runner는 `wasm-direct run --gui`로 Polyverse 창을 엽니다. `polyasm_entry`는 `Color`를 호출자가 준 주소에 쓰므로, 창은 그 주소의 네 채널로 픽셀을 칠합니다. 각 픽셀의 계산을 맡을 machine은 polytime placement가 고릅니다.

## Rust runner

```sh
cargo run -p wasm-direct-example-polyverse-palette
```
