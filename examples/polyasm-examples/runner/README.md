# PolyASM 예제 컴파일 도구

사용자 코드는 [`examples`](../../README.md)의 짧은 `lib.rs`에 있습니다. 이 crate는 각 예제를 설치된 PolyASM 툴체인으로 컴파일합니다.

## Rust에서 PolyASM으로

```sh
cargo run -p wasm-direct-example-polyasm-examples -- gradient
cargo run -p wasm-direct-example-polyasm-examples -- curve
cargo run -p wasm-direct-example-polyasm-examples -- pulse
cargo run -p wasm-direct-example-polyasm-examples -- palette
```

기본 툴체인은 `polyasm-stage1-llvm`, backend는 `llvm`입니다. `--toolchain`과 `--backend cranelift`로 바꿉니다. backend 선택은 Cargo `--config`의 `target.<triple>.rustflags`로 툴체인에 전달합니다. LLVM lane의 `rustc`는 자신의 LLVM backend 안에서 crate를 PolyASM으로 낮추고 `.poly`를 씁니다.

XDP 예제는 64비트, 나머지 예제는 32비트 PolyASM을 기본으로 사용합니다.
`--target polyasm32-unknown-unknown` 또는 `--target polyasm64-unknown-unknown`으로 명시합니다.

예제 이름을 생략하면 `hello-world` 바이트의 체크섬을 호스트에서 계산해 기록합니다.

## 네이티브 창 표시

```sh
cargo run -p wasm-direct-example-polyasm-examples -- curve --window --software --frames 3
```

`--window`는 컴파일한 `.poly`를 `wasm-direct run --gui`에 넘겨 Polyverse 창에 표시합니다. 진입 함수는 컨테이너가 선언한 `polyasm_entry`입니다. 창 설정은 `--width`(`EXAMPLE_GUI_WIDTH`), `--height`(`EXAMPLE_GUI_HEIGHT`), `--frames`(`EXAMPLE_GUI_FRAMES`), `--software`(`EXAMPLE_GUI_SOFTWARE`)로 정합니다. `wasm-direct` 빌드는 `--cargo`(`CARGO`)와 `--target-dir`(`CARGO_TARGET_DIR`)을 따릅니다. `polyverse-*` runner는 모든 설정을 이 인자로 명시해 이 도구를 실행합니다.
