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
