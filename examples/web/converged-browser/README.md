# CNV1 브라우저

```sh
just example-web converged-browser
```

추가 인자 없이 기본 예제를 실행합니다. 옵션은 `--help`로 확인합니다.

`guest/`는 [CNV1 예제](../converged-nvme-websocket/README.md)의 프로토콜 정의를
공유하고 `runner/`는 Rust HTTP 서버입니다. `client.mjs`는 브라우저에서
WebSocket 요청과 완료·읽기 대조를 처리합니다.

```sh
cargo run -p wasm-direct-example-web-converged-browser -- 8090
```

runner가 새 파일 이미지와 Rust/Wasm CNV1 backend를 준비하고 페이지의 서비스
주소를 채운 뒤 `http://127.0.0.1:8090`을 출력합니다. 페이지를 열고 연결 버튼을
누릅니다. 쓰기 확인은 WRITE → FLUSH → READ 뒤 전체 바이트를 비교합니다. 읽기
전용 NVMe backend는 WRITE와 FLUSH에 상태 3을 답합니다. 브라우저 시계와 서버
시계의 차이는 화면 표시에만 씁니다.
