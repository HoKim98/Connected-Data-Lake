# PolyASM 예제 컴파일 도구

사용자 코드는 [`examples`](../../README.md)의 짧은 `lib.rs`에 있습니다. 이 crate는 각 예제를 설치된 PolyASM 툴체인으로 컴파일합니다.

## Rust에서 PolyASM으로

```sh
cargo run -p wasm-direct-example-polyasm-examples -- gradient
cargo run -p wasm-direct-example-polyasm-examples -- curve
cargo run -p wasm-direct-example-polyasm-examples -- pulse
cargo run -p wasm-direct-example-polyasm-examples -- palette
```

기본 툴체인은 `polyasm-stage1-llvm`, backend는 `llvm`입니다. `--toolchain`과 `--backend cranelift`로 바꿉니다. 도구는 출력 디렉터리의 `.poly`를 읽어 컨테이너 형식을 해석합니다.

XDP 예제는 64비트, 나머지 예제는 32비트 PolyASM을 기본으로 사용합니다.
`--target polyasm32-unknown-unknown` 또는 `--target polyasm64-unknown-unknown`으로 명시합니다.

인자 없이 실행하면 `hello-world` 바이트의 체크섬을 네이티브로 계산해 출력합니다.

## 네이티브 창 표시

```sh
cargo run -p wasm-direct-example-polyasm-examples -- curve --window --software --frames 3
```

`--window`는 컴파일한 shader를 링크해 진입 함수를 찾고, `wasm-direct`를 빌드해 Polyverse 창에 표시합니다. 창 설정은 `--width`(`EXAMPLE_GUI_WIDTH`), `--height`(`EXAMPLE_GUI_HEIGHT`), `--frames`(`EXAMPLE_GUI_FRAMES`), `--software`(`EXAMPLE_GUI_SOFTWARE`)로 정합니다. `wasm-direct` 빌드는 `--cargo`(`CARGO`)와 `--target-dir`(`CARGO_TARGET_DIR`)을 따릅니다. `polyverse-*` runner는 모든 설정을 이 인자로 명시해 이 도구를 실행합니다.

툴체인 빌드의 rustc 플래그는 `--polyasm32-rustflags`, `--polyasm64-rustflags`, `--encoded-rustflags`, `--rustflags`가 받고, 각 인자는 대응하는 Cargo 환경 변수(`CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS`, `CARGO_TARGET_POLYASM64_UNKNOWN_UNKNOWN_RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `RUSTFLAGS`)를 기본값으로 읽습니다. `--llvm-emitter`(`POLYASM_LLVM_EMITTER`)는 LLVM emitter를 지정하고, 기본값은 이 도구 옆의 `polyasm-llvm-emit`입니다.
