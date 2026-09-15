# Converged NVMe-over-WebSocket

```sh
just example-web converged-nvme-websocket
```

추가 인자 없이 기본 예제를 실행합니다. 옵션은 `--help`로 확인합니다.


`guest/`는 Wasm 안에서 WebSocket handshake·프레임·CNV1 검증과 완료를
처리합니다. `runner/`는 Wasmtime으로 guest를 로드하고 wasm-direct eDMA와
파일 또는 읽기 전용 NVMe backend를 연결합니다. CLI도 Rust입니다.

## 빌드

저장소 루트 workspace와 설치된 nightly Rust 툴체인을 사용합니다.

```sh
cargo build --offline -p converged-nvme-websocket-guest   --target wasm32-unknown-unknown --release
cargo build --offline -p converged-nvme-websocket-runner
cargo test --offline -p converged-nvme-websocket-runner
```

## 전용 파일 실행

새 파일 경로를 지정합니다. 기존 파일·링크·장치를 덮어쓰지 않습니다.
파일 크기는 16 MiB, 블록은 4096바이트, namespace ID는 1입니다.

```sh
target/debug/converged-nvme-websocket-runner   --module target/wasm32-unknown-unknown/release/converged_nvme_websocket_guest.wasm   --fixture-new /tmp/cdl-cnv1-new.bin --listen 127.0.0.1:9098 --connections 3
```

다른 터미널에서 Rust CLI를 실행합니다.

```sh
cargo run -p converged-nvme-websocket-runner --bin client -- 127.0.0.1:9098 read 1 0 1
cargo run -p converged-nvme-websocket-runner --bin client -- 127.0.0.1:9098 write 1 0 1 /path/to/4096-byte-input
cargo run -p converged-nvme-websocket-runner --bin client -- 127.0.0.1:9098 flush 1
```

CLI는 모든 correlation 필드·상태·payload 길이를 확인하고 SHA-256을 출력합니다.
`--connections`의 기본값은 1이며 연결마다 새 guest 인스턴스를 사용합니다.
브라우저 UI는 [converged-browser](../converged-browser/README.md)입니다.

## 읽기 전용 NVMe

`--fixture-new` 대신 `--nvme-readonly /dev/nvme0n1 --verify-readonly`를
사용합니다. backend는 O_RDONLY로 장치를 열고 실제 namespace ID·블록 크기·
용량을 조회합니다. NVMe Read만 제출하며 WRITE·FLUSH는 상태 3으로 거부합니다.
`--verify-readonly`는 반환 데이터를 별도 pread와 대조합니다.
장치 권한이 필요하며 서버는 loopback 주소만 허용합니다.

512바이트 블록 장치는 CLI 마지막 인수로 블록 크기를 지정합니다.

```sh
cargo run -p converged-nvme-websocket-runner --bin client --   127.0.0.1:9098 read 1 0 8 unused 512
```

기능 검증에는 전용 파일을 사용합니다. 실제 장치의 동작은 장치 환경에서
별도로 검증해야 합니다. 생성한 파일·로그·Wasm은 저장소에 커밋하지 않습니다.
