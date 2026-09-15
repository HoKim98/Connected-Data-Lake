# CNV1 브라우저

```sh
just example-web converged-browser
```

추가 인자 없이 기본 예제를 실행합니다. 옵션은 `--help`로 확인합니다.


`guest/`는 CNV1 프로토콜 정의를 공유하고 `runner/`는 Rust HTTP 서버입니다.
`client.mjs`는 브라우저에서 WebSocket 요청과 완료·읽기 검증을 처리합니다.

1. [CNV1 예제](../converged-nvme-websocket/README.md)의 guest와 runner를 빌드합니다.
2. 전용 파일 backend를 `127.0.0.1:8089`에서 실행합니다.
3. 저장소 루트에서 UI 서버를 실행합니다.

```sh
cargo run -p converged-browser-runner -- 8090
```

`http://127.0.0.1:8090`을 열고 연결 버튼을 누릅니다. runner가 새 파일 이미지와 Rust/Wasm CNV1 backend를 자동으로 준비하고 서비스 주소를 채웁니다.
쓰기 확인은 WRITE → FLUSH → READ 뒤 전체 바이트를 비교합니다.
읽기 전용 NVMe backend는 WRITE와 FLUSH를 거부합니다.
브라우저 시계와 서버 시계의 차이를 성능 측정으로 해석하지 않습니다.
