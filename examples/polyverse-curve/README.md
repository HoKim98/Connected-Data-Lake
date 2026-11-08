# Polyverse 부드러운 곡선

```sh
just example polyverse-curve
```

이 명령은 guest를 PolyASM으로 빌드하고 GUI 창을 엽니다. `--software --frames 3`은 소프트웨어 그래픽 어댑터로 3프레임을 표시하고 창을 닫습니다.

이 예제는 양 끝에서 기울기가 0인 `smoothstep` 곡선을 계산합니다. 전체 코드는 [guest/src/lib.rs](guest/src/lib.rs)에 있습니다. 셰이더 입력 `horizontal`은 화면의 가로 좌표이며 0부터 1까지 변합니다.

```rust
pub fn polyasm_entry(horizontal: f32) -> f32 {
    horizontal * horizontal * (3.0 - 2.0 * horizontal)
}
```

곱셈과 뺄셈만으로 부드러운 색 전환을 만듭니다. 각 픽셀의 계산을 맡을 machine은 polytime placement가 고릅니다.

```rust
#[export(namespace = "polyverse")]
pub async fn curve() -> Result<()> {
    require_always::<BoundedLoops, _>(polyasm_entry);
    black_box(polyasm_entry(black_box(0.5)));
    Ok(())
}
```

`#[export]`는 `curve`를 `polyverse/curve` 작업으로 공개하고, 작업은 가운데 열 `0.5`를 셰이딩합니다. `require_always`는 `polyasm_entry`를 이미지의 레코드로 남기고, 그 레코드의 모든 반복이 끝나는지 컴파일러에 묻습니다.

## Rust runner

```sh
cargo run -p wasm-direct-example-polyverse-curve
```
