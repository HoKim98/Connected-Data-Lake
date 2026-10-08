# 데이터 보유 위치에서 ERROR 로그 검색

```sh
just example-web converged-case
```

추가 인자 없이 기본 예제를 실행합니다. 옵션은 `--help`로 확인합니다.

`guest/src/lib.rs`는 스트리밍 `LineFilter`와 `contains_literal`을 사용합니다.
`runner/`는 전용 CNV1 Rust/Wasm backend를 실행하고 로그 생성·WRITE·FLUSH·파일
이미지 대조, HTTP 데이터 목록·검색·결과 다운로드를 담당합니다. `ui.mjs`는
브라우저 화면과 전체 결과의 SHA-256 대조를 담당합니다.

## 실행

저장소 루트에서 [CNV1 guest/runner](../converged-nvme-websocket/README.md)를
빌드한 뒤 실행합니다. 새 출력 디렉터리는 저장소 밖에 지정합니다.

```sh
cargo build -p wasm-direct-example-web-converged-case -p wasm-direct-example-web-converged-nvme-websocket
cargo run -p wasm-direct-example-web-converged-case --   target/debug/wasm-direct-example-web-converged-nvme-websocket   target/wasm32-unknown-unknown/release/wasm_direct_example_web_converged_nvme_websocket_guest.wasm   /tmp/cdl-converged-case-new
```

출력된 URL에서 데이터와 ERROR 검색을 선택합니다. 결과 전체를 수신하고
바이트 수·SHA-256·레코드 수를 대조한 뒤 페이지별 보기와 다운로드를 제공합니다.

## 실행 범위

- 90,000개 일반 레코드, 64 KiB 경계를 가로지르는 ERROR, 긴 UTF-8 레코드,
  마지막 LF가 없는 레코드를 담은 로그와 일치 항목이 없는 로그를 생성합니다.
- 매 검색은 CNV1을 통해 전체 입력을 읽고 불변 snapshot digest를 대조합니다.
- `/api/input`은 Pull 비교용 전체 입력, `/api/query`는 보유 위치의 Rust
  필터 결과를 제공합니다. 선택 정책은 사용자에게 전송하는 논리 바이트를
  최소화합니다.
- 데이터 ID·버전·작업·타겟이 일치하는 요청만 결과를 만듭니다.
- 이 로컬 예제는 요청을 순차 처리하고 입력과 결과를 메모리에 보유합니다.
  레코드는 최대 64 MiB입니다. 준비 작업과 쿼리별 CNV1 payload를 구분합니다.
- 생성 결과·스크린샷·측정값은 소스 저장소 밖에 둡니다.
