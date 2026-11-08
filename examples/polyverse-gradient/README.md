# Polyverse 그라데이션

```sh
just example polyverse-gradient
```

이 명령은 guest를 PolyASM으로 빌드하고 GUI 창을 엽니다. `--software --frames 3`은 소프트웨어 그래픽 어댑터로 3프레임을 표시하고 창을 닫습니다.

이 예제는 가로 좌표 하나를 받아 왼쪽에서 오른쪽으로 부드럽게 밝아지는 셰이더 값을 계산합니다. 전체 코드는 [guest/src/lib.rs](guest/src/lib.rs)에 있습니다. 모든 machine이 같은 코드를 쓰도록 `no_std`로 작성합니다.

```rust
#![no_std]
```

0부터 1까지의 가로 좌표를 제곱하면 어두운 영역이 조금 더 길게 이어지는 그라데이션이 됩니다.

```rust
pub fn polyasm_entry(horizontal: f32) -> f32 {
    horizontal * horizontal
}
```

각 픽셀의 계산을 맡을 machine은 polytime placement가 고릅니다.

```rust
#[export(namespace = "polyverse")]
pub async fn gradient() -> Result<()> {
    require_always::<BoundedLoops, _>(polyasm_entry);
    black_box(polyasm_entry(black_box(0.5)));
    Ok(())
}
```

`#[export]`는 `gradient`를 `polyverse/gradient` 작업으로 공개하고, 작업은 가운데 열 `0.5`를 셰이딩합니다. `require_always`는 `polyasm_entry`를 이미지의 레코드로 남기고, 그 레코드의 모든 반복이 끝나는지 컴파일러에 묻습니다.

## Rust runner

```sh
cargo run -p wasm-direct-example-polyverse-gradient
```
