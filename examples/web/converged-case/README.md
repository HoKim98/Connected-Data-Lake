# CNV1 로그의 ERROR 레코드 검색

```sh
just example-web converged-case
```

인자를 생략하면 기본 예제를 실행합니다. 옵션은 `--help`로 확인합니다.

`guest/src/lib.rs`는 스트리밍 `LineFilter`와 `contains_literal`을 사용합니다.
`runner/`는 전용 CNV1 Rust/Wasm backend를 실행하고 로그 생성·WRITE·FLUSH와
HTTP 데이터 목록·검색·결과 다운로드를 담당합니다. `ui.mjs`는 브라우저 화면과
결과 페이지 보기를 담당합니다.

## 실행

기본 실행에서 runner는 [CNV1 guest/runner](../converged-nvme-websocket/README.md)를
대상 디렉터리에 빌드하고 그 아래 `examples`에 새 출력 디렉터리를 만듭니다. 위치
인자는 backend 실행 파일, guest 모듈, 저장소 밖의 새 출력 디렉터리를 순서대로
지정합니다.

```sh
cargo build --release -p wasm-direct-example-web-converged-nvme-websocket
cargo build --release -p wasm-direct-example-web-converged-nvme-websocket-guest --target wasm32-unknown-unknown
cargo run --release -p wasm-direct-example-web-converged-case -- target/release/wasm-direct-example-web-converged-nvme-websocket target/wasm32-unknown-unknown/release/wasm_direct_example_web_converged_nvme_websocket_guest.wasm /tmp/cdl-converged-case-new
```

기록된 URL에서 데이터와 ERROR 검색을 선택합니다. 페이지는 결과 전체를 수신하고
레코드 수·바이트 수, 페이지별 보기와 다운로드를 제공합니다.

## 실행 범위

- 90,000개 일반 레코드, 64 KiB 경계를 가로지르는 ERROR, 긴 UTF-8 레코드,
  파일 끝에서 닫히는 마지막 레코드를 담은 로그와 ERROR 레코드 0개의 로그를
  생성합니다.
- 매 검색은 CNV1을 통해 전체 입력을 읽습니다.
- `/api/input`은 전체 입력, `/api/query`는 ERROR 필터 guest의 결과를
  제공합니다.
- 데이터 ID와 작업을 지정한 요청이 결과를 만듭니다.
- 이 로컬 예제는 요청을 순차 처리하고 입력과 결과를 메모리에 보유합니다.
  레코드는 최대 64 MiB입니다. 준비 작업과 쿼리별 CNV1 payload를 구분합니다.
- 생성 결과·스크린샷·측정값은 소스 저장소 밖에 둡니다.
