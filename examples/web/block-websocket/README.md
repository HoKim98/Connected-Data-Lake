# WebSocket 블록 I/O

```sh
just example-web block-websocket
```

추가 인자 없이 기본 예제를 실행합니다. 옵션은 `--help`로 확인합니다.


`guest/src/lib.rs`는 CDLB 요청 검증과 읽기·쓰기·flush를 처리합니다.
`runner/src/main.rs`는 전용 파일을 열고 HTTP/WebSocket 서버를 실행합니다.
JavaScript는 브라우저 UI와 브라우저 프로토콜 인코딩에만 사용합니다.

저장소 루트에서 실행합니다. 생성 파일은 저장소 밖에 둡니다.

```sh
IMAGE=$(mktemp /tmp/cdl-block-image.XXXXXX)
truncate -s 16M "$IMAGE"
cargo run -p block-websocket-runner -- "$IMAGE" 127.0.0.1:8091
```

`http://127.0.0.1:8091`에서 블록을 읽거나 WRITE → FLUSH → READ로
모든 바이트를 비교합니다. 서버는 기존 일반 파일만 허용하며 심볼릭 링크,
빈 파일, 4096바이트 배수가 아닌 파일과 다른 출처의 요청을 거부합니다.
동시에 연결한 클라이언트는 하나의 파일 잠금을 공유합니다.

```sh
cargo test -p block-websocket-guest -p block-websocket-runner
```

CDLB는 애플리케이션 블록 프로토콜입니다. 실제 Wasm/eDMA/NVMe 경로는
[converged-nvme-websocket](../converged-nvme-websocket/README.md)을 사용합니다.
