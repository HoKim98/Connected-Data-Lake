# WebSocket 블록 I/O

```sh
just example-web block-websocket
```

인자를 생략하면 기본 예제를 실행합니다. 옵션은 `--help`로 확인합니다.

`guest/src/lib.rs`는 CDLB 요청 수락과 읽기·쓰기·flush를 처리합니다.
`runner/src/main.rs`는 전용 파일을 열고 HTTP/WebSocket 서버를 실행합니다.
JavaScript는 브라우저 UI와 브라우저 프로토콜 인코딩을 담당합니다.

저장소 루트에서 실행합니다. 생성 파일은 저장소 밖에 둡니다.

```sh
IMAGE=$(mktemp /tmp/cdl-block-image.XXXXXX)
truncate -s 16M "$IMAGE"
cargo run -p wasm-direct-example-web-block-websocket -- "$IMAGE" 127.0.0.1:8091
```

`http://127.0.0.1:8091`에서 블록을 읽거나 패턴을 WRITE하고 FLUSH합니다.
서버는 크기가 4096바이트의 양의 배수인 일반 파일을 열고, 같은 출처의 요청에
답합니다. 모든 클라이언트 연결은 하나의 파일 잠금을 공유합니다. 이미지 인자를
생략하면 runner가 대상 디렉터리의 `examples` 아래에 4 MiB 새 이미지를 만듭니다.

CDLB는 애플리케이션 블록 프로토콜입니다. Wasm/eDMA 블록 경로는
[converged-nvme-websocket](../converged-nvme-websocket/README.md)을 사용합니다.

## 작업으로 공개하기

```rust
#[export(namespace = "block-websocket")]
pub async fn round_trip() -> Result<u32>
```

`#[export]`는 `round_trip`을 `block-websocket/round-trip` 작업으로 공개합니다.
작업은 한 블록의 `Vec<u8>` 메모리 이미지에서 블록 0에 바이트 `90`을 WRITE하고
같은 블록을 READ하여 첫 바이트 `90`을 반환합니다.

```sh
RUSTC_BOOTSTRAP=1 cargo +polyasm-stage1-llvm rustc --release --lib \
  -p wasm-direct-example-web-block-websocket-guest \
  --target polyasm32-unknown-unknown --crate-type cdylib \
  -Zbuild-std=core,alloc
cargo run -p wasm-direct --release --no-default-features \
  --features dylib-polytime,tracing -- run \
  target/polyasm32-unknown-unknown/release/wasm_direct_example_web_block_websocket_guest.poly
```

`wasm-direct`는 이미지의 `block-websocket/round-trip` 작업을 실행하고
`block-websocket/round-trip: 90`을 기록합니다.
