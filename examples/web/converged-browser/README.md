# CNV1 브라우저

```sh
just example-web converged-browser
```

인자를 생략하면 기본 예제를 실행합니다. 옵션은 `--help`로 확인합니다.

`guest/`는 [CNV1 예제](../converged-nvme-websocket/README.md)의 프로토콜 정의를
공유하고 `runner/`는 Rust HTTP 서버입니다. `client.mjs`는 브라우저에서
WebSocket 요청과 완료를 처리합니다.

```sh
cargo run -p wasm-direct-example-web-converged-browser -- 8090
```

runner는 새 파일 이미지와 Rust/Wasm CNV1 backend를 준비하고 페이지의 서비스
주소를 채워 `http://127.0.0.1:8090`을 기록합니다. 페이지를 열고 연결 버튼을
누릅니다. 패턴 쓰기는 WRITE와 FLUSH를 보내고, 블록 읽기는 읽은 바이트 수와 첫
바이트들을 기록합니다. 읽기 전용 블록 backend는 WRITE와 FLUSH에 상태 3을
답합니다.
