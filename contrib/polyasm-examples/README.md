# 예제 검증 도구

사용자 코드는 [`examples`](../../examples/README.md)의 짧은 `lib.rs`에 있습니다. 이 crate는 컴파일과 실행 검증을 모아 둡니다.

## Rust에서 PolyASM으로

```sh
cargo run -p polyasm-examples --features std -- gradient
cargo run -p polyasm-examples --features std -- curve
cargo run -p polyasm-examples --features std -- pulse
```

기본 툴체인은 `polyasm-stage1-llvm`, backend는 `llvm`입니다. `--toolchain`과 `--backend cranelift`로 바꿀 수 있습니다. 도구는 출력 디렉터리의 `.poly`가 실제로 존재하고 컨테이너 형식이 유효한지 확인합니다.

XDP 예제는 64비트, 나머지 예제는 32비트 PolyASM을 기본으로 사용합니다.
`--target polyasm32-unknown-unknown` 또는 `--target polyasm64-unknown-unknown`으로 명시할 수 있습니다.

## 네이티브 wgpu

```sh
cargo test -p polyasm-examples --features std,compiler-tests --test shaders
```

시험은 Rust 게스트를 다시 컴파일하고 `.poly`의 진입점을 찾아 WGSL로 내립니다. 각 예제에서 257개 compute 입력과 256개 fragment 픽셀을 검사합니다. 이 시험은 소프트웨어 GPU 어댑터를 요청합니다.

Cranelift로 컴파일한 Rust 게스트도 같은 검사에 넣을 수 있습니다.

```sh
POLYASM_EXAMPLE_BACKEND=cranelift \
POLYASM_EXAMPLE_TARGET_DIR=/mnt/build/connected-data-lake/target/polyasm-shader-cranelift-target \
  cargo test -p polyasm-examples --features std,compiler-tests --test shaders
```

## 브라우저 WebGPU

위의 세 게스트를 먼저 컴파일합니다. `wasm-bindgen-cli`는 현재 lockfile과 같은 버전으로 설치합니다.

```sh
CARGO_TARGET_DIR=/mnt/build/connected-data-lake/target/polyverse-bindgen-build \
  cargo install wasm-bindgen-cli --version 0.2.126 --locked \
  --root /mnt/build/connected-data-lake/target/polyverse-browser-tools
```

Chrome과 같은 버전의 ChromeDriver를 준비하고, 두 실행 파일의 위치를 지정합니다. `webdriver.json`의 `binary`에는 Chrome 실행 파일의 절대 경로를 씁니다.

```json
{
  "goog:chromeOptions": {
    "binary": "/absolute/path/to/chrome",
    "args": ["--enable-unsafe-webgpu"]
  }
}
```

```sh
export CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=/mnt/build/connected-data-lake/target/polyverse-browser-tools/bin/wasm-bindgen-test-runner
export CHROMEDRIVER=/absolute/path/to/chromedriver
export WASM_BINDGEN_TEST_WEBDRIVER_JSON=/absolute/path/to/webdriver.json
export WASM_BINDGEN_TEST_TIMEOUT=90
cargo test -p polyasm-examples --features std,compiler-tests \
  --target wasm32-unknown-unknown --test browser
```

브라우저에서 `.poly`를 직접 읽고 WGSL로 변환합니다. 세 예제의 compute 결과를 확인한 다음, Polyverse canvas에 세 프레임을 표시하고 종료 상태를 검사합니다.

서버에서 소프트웨어 Vulkan을 사용할 때는 테스트용 Chrome에 `--use-angle=swiftshader`, `--use-vulkan=swiftshader`, `--enable-features=Vulkan`을 추가할 수 있습니다. 드라이버 설정은 [wasm-bindgen 브라우저 시험 문서](https://wasm-bindgen.github.io/wasm-bindgen/wasm-bindgen-test/browsers.html), 브라우저 실행 설정은 [Chrome의 WebGPU 시험 문서](https://developer.chrome.com/blog/supercharge-web-ai-testing)를 참고하십시오.
