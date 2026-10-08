# Converged NVMe-over-WebSocket

```sh
just example-web converged-nvme-websocket
```

추가 인자 없이 기본 예제를 실행합니다. 옵션은 `--help`로 확인합니다.


`guest/`는 Wasm 안에서 WebSocket handshake·프레임·CNV1 요청 수락과 완료를
처리합니다. `runner/`는 Wasmtime으로 guest를 로드하고 wasm-direct eDMA와
파일 또는 읽기 전용 NVMe backend를 연결합니다. CLI도 Rust입니다.

## 빌드

저장소 루트 workspace와 설치된 nightly Rust 툴체인을 사용합니다.

```sh
cargo build --offline -p wasm-direct-example-web-converged-nvme-websocket-guest   --target wasm32-unknown-unknown --release
cargo build --offline -p wasm-direct-example-web-converged-nvme-websocket
```

## 전용 파일 실행

새 파일 경로를 지정합니다. runner는 그 경로에 새 파일을 만들고 기존 파일·링크·장치는 그대로 둡니다.
파일 크기는 16 MiB, 블록은 4096바이트, namespace ID는 1입니다.

```sh
target/debug/wasm-direct-example-web-converged-nvme-websocket   --module target/wasm32-unknown-unknown/release/wasm_direct_example_web_converged_nvme_websocket_guest.wasm   --file-new /tmp/cdl-cnv1-new.bin --listen 127.0.0.1:9098 --connections 3
```

다른 터미널에서 Rust CLI를 실행합니다.

```sh
cargo run -p wasm-direct-example-web-converged-nvme-websocket --bin client -- 127.0.0.1:9098 read 1 0 1
cargo run -p wasm-direct-example-web-converged-nvme-websocket --bin client -- 127.0.0.1:9098 write 1 0 1 /path/to/4096-byte-input
cargo run -p wasm-direct-example-web-converged-nvme-websocket --bin client -- 127.0.0.1:9098 flush 1
```

CLI는 모든 correlation 필드·상태·payload 길이를 대조하고 SHA-256을 출력합니다.
`--connections`의 기본값은 1이며 연결마다 새 guest 인스턴스를 사용합니다.
브라우저 UI는 [converged-browser](../converged-browser/README.md)입니다.

## 읽기 전용 NVMe

`--file-new` 대신 `--nvme-readonly /dev/nvme0n1`을 사용합니다. backend는
O_RDONLY로 장치를 열고 실제 namespace ID·블록 크기·용량을 조회합니다. NVMe
Read만 제출하며 WRITE·FLUSH에는 상태 3을 답합니다. 장치 권한이 필요하며 서버는
loopback 주소에만 바인드합니다.

512바이트 블록 장치는 CLI 마지막 인수로 블록 크기를 지정합니다.

```sh
cargo run -p wasm-direct-example-web-converged-nvme-websocket --bin client --   127.0.0.1:9098 read 1 0 8 unused 512
```

생성한 파일·로그·Wasm은 저장소 밖에 둡니다.
