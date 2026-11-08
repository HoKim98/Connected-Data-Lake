# Polyverse 가운데 띠

```sh
just example polyverse-pulse
```

이 명령은 guest를 PolyASM으로 빌드하고 GUI 창을 엽니다. `--software --frames 3`은 소프트웨어 그래픽 어댑터로 3프레임을 표시하고 창을 닫습니다.

이 예제는 화면 가운데가 가장 밝고 양쪽 끝은 0인 띠를 만듭니다. 전체 코드는 [guest/src/lib.rs](guest/src/lib.rs)에 있습니다. 좌표와 그 반대 좌표를 곱하고 4를 곱하면 곱셈만으로 중앙의 최댓값 1을 얻습니다.

```rust
pub fn polyasm_entry(horizontal: f32) -> f32 {
    4.0 * horizontal * (1.0 - horizontal)
}
```

각 픽셀의 계산을 맡을 machine은 polytime placement가 고릅니다.

```rust
#[export(namespace = "polyverse")]
pub async fn pulse() -> Result<()> {
    require_always::<BoundedLoops, _>(polyasm_entry);
    black_box(polyasm_entry(black_box(0.5)));
    Ok(())
}
```

`#[export]`는 `pulse`를 `polyverse/pulse` 작업으로 공개하고, 작업은 가운데 열 `0.5`를 셰이딩합니다. `require_always`는 `polyasm_entry`를 이미지의 레코드로 남기고, 그 레코드의 모든 반복이 끝나는지 컴파일러에 묻습니다.

## Rust runner

```sh
cargo run -p wasm-direct-example-polyverse-pulse
```
