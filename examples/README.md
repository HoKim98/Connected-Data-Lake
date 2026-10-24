# 예제

## 실행

```sh
just example polyasm-checksum
just example polyasm-checksum "hello world"
just example lakehouse-q6
just example-web block-websocket
```

모든 runner는 release 프로필과 clap을 사용합니다. 인자를 생략하면 기본 데모를
실행하고, 필요한 입력 파일과 guest를 준비합니다. 서버 예제는 실행 후 요청을
기다립니다. 로컬 경로·장치·접속 정보는 Git에서 제외한 `.env`에 설정합니다.
설정 항목은 [`.env.example`](../.env.example)을 참고하세요.
`base/runner`는 공통 라이브러리이며, CXL·connected 실험 도구는 host runner만 제공합니다.

guest가 있는 예제는 `hello-world`처럼 `guest/Cargo.toml`, `guest/src/`,
`runner/Cargo.toml`, `runner/src/`로 나눕니다. Rust 소스는 각 예제의
`guest/src/`와 `runner/src/`에 둡니다. 웹 예제는 `web/<name>/`에 모읍니다.
`web/base/`는 웹 runner가 공유하는 라이브러리입니다.
JavaScript는 웹의 브라우저 코드에 쓰고, 서버·CLI·빌드 runner는 Rust로
작성합니다. 생성 출력과 의존성 캐시는 소스 저장소 밖에 보관합니다.

SQL은 각 예제의 `sql/`에 둡니다. 예제의 자동화는 Rust runner 명령으로
구현합니다.

구조 검사는 `hack/`의 정렬 스크립트가 `examples` 경로를 인자로 받아 맡습니다.

[WebSocket 블록 I/O와 요청 추적](web/block-websocket/README.md)은 브라우저·CLI의
블록 읽기·쓰기·flush를 전용 파일 이미지에 연결하는 기능 예제입니다.

새 PolyASM 예제는 짧은 `lib.rs` 하나로 한 가지 동작만 보여 줍니다. 먼저 평범한 Rust 함수로 결과를 확인하고, 같은 소스를 Cranelift 기반 PolyASM 툴체인으로 컴파일합니다.

## 전체 예제

| 명령                                                                                                               | 설명                                                                                                          | runner                                           |
| ------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------- | ------------------------------------------------ |
| `just example polyasm-examples`                                                                                    | 기본 체크섬 데모 및 PolyASM 툴체인 컴파일 실행                                                                | [소스](polyasm-examples/runner/)                 |
| `just example base`                                                                                                | 공통 clap 설정, guest 빌드와 설정 템플릿 렌더링                                                               | [소스](base/runner/)                             |
| `just example connectable-connected-experiment`                                                                    | 생성한 로그로 로컬 connected 실행 실험                                                                        | [소스](connectable-connected-experiment/runner/) |
| `just example cxl`                                                                                                 | mmap 매핑의 수명과 해제 동작 확인                                                                             | [소스](cxl/runner/)                              |
| `just example cxl-experiments`                                                                                     | 소켓 쌍의 왕복 지연 측정 및 CXL 실험 도구                                                                     | [소스](cxl-experiments/runner/)                  |
| `just example furiosa-npu-driver-rngd`                                                                             | wasm-direct-core 기반 RNGD 커널 드라이버를 빌드하고 QEMU guest 에서 적재                                      | [소스](furiosa-npu-driver-rngd/runner/)          |
| `just example furiosa-inference catalog --hugging-face` / `just example furiosa-inference run --out <result.json>` | 공식 NPU 모델 목록과 기존 모델 서비스의 동일 VM 성능 비교                                                     | [소스](furiosa-inference/runner/)                |
| `just example hello-world`                                                                                         | Wasm guest를 빌드하고 기본 작업 실행                                                                          | [소스](hello-world/runner/)                      |
| `just example lakehouse-q6`                                                                                        | 생성한 Parquet 입력으로 Q6 guest 실행                                                                         | [소스](lakehouse-q6/runner/)                     |
| `just example operators`                                                                                           | 연산자 행 하나를 PolyASM guest 로 Polytime lane 에서 실행하고 결과 행을 wasm-direct-fs 저장소에 기록          | [소스](operators/runner/)                        |
| `just example placement-cost`                                                                                      | 변경되는 두 관계의 조인을 pull·offload·sync 세 방법으로 답하고 주기마다 옮긴 바이트와 시간 측정               | [소스](placement-cost/runner/)                   |
| `just example placement-cost-parquet`                                                                              | Parquet 관계의 key·value 열을 투영해 placement-cost snapshot 작성                                             | [소스](placement-cost-parquet/runner/)           |
| `just example placement-online`                                                                                    | 다섯 질의 흐름에서 pull·offload·sync와 Rent(myopic·credit) 배치의 바이트와 오프라인 최소 대비 비율 측정       | [소스](placement-online/runner/)                 |
| `just example polyasm-atomic`                                                                                      | 원자적 카운터 증가                                                                                            | [소스](polyasm-atomic/runner/)                   |
| `just example polyasm-bench`                                                                                       | guest를 native·Wasmtime·PolyASM 엔진으로 빌드하고 시나리오별 실행 시간 측정                                   | [소스](polyasm-bench/runner/)                    |
| `just example polyasm-checksum`                                                                                    | 기본 문자열 또는 입력 문자열의 체크섬                                                                         | [소스](polyasm-checksum/runner/)                 |
| `just example polyasm-xdp`                                                                                         | 기본 Ethernet 헤더 또는 입력 패킷 필터링                                                                      | [소스](polyasm-xdp/runner/)                      |
| `just example polyverse-curve`                                                                                     | 곡선 shader를 네이티브 GUI 창에 표시                                                                          | [소스](polyverse-curve/runner/)                  |
| `just example polyverse-gradient`                                                                                  | 그라데이션 shader를 네이티브 GUI 창에 표시                                                                    | [소스](polyverse-gradient/runner/)               |
| `just example polyverse-palette`                                                                                   | RGBA 팔레트를 네이티브 GUI 창에 표시                                                                          | [소스](polyverse-palette/runner/)                |
| `just example polyverse-pulse`                                                                                     | 펄스 shader를 네이티브 GUI 창에 표시                                                                          | [소스](polyverse-pulse/runner/)                  |
| `just example python`                                                                                              | 임의의 Python 파일을 PolyASM RustPython 인터프리터로 wasm-direct 에서 실행. `--script <file.py>` 로 파일 지정 | [소스](python/runner/)                           |
| `just example python-chat --gateway <fs-root>`                                                                     | furiosa-llm `LLM.chat` 프로그램을 그대로 실행하고 gateway 의 모델이 응답                                      | [소스](python-chat/guest/main.py)                |
| `just example python-devices --gateway <fs-root> --gateway-watch <dir> --gateway-ready /polylogy/v1/devices`       | furiosa-smi 장치 목록 프로그램을 그대로 실행하고 polylogy 가 응답                                             | [소스](python-devices/guest/main.py)             |
| `just example python-files`                                                                                        | open·os·pathlib 파일 작업을 wasm-direct-fs 저장소에서 실행                                                    | [소스](python-files/guest/main.py)               |
| `just example python-generate --gateway <fs-root>`                                                                 | furiosa-llm quick-start `LLM.generate` 를 그대로 실행                                                         | [소스](python-generate/guest/main.py)            |
| `just example python-hello`                                                                                        | 인사, `sys.platform`, `sys.argv`, 함수·클래스 결과와 JSON 왕복 출력                                           | [소스](python-hello/guest/main.py)               |
| `just example python-openai --gateway <fs-root>`                                                                   | OpenAI 동기 클라이언트의 completions·chat.completions 호출                                                    | [소스](python-openai/guest/main.py)              |
| `just example python-openai-stream --gateway <fs-root>`                                                            | AsyncOpenAI 스트리밍 chat 응답을 조각마다 출력                                                                | [소스](python-openai-stream/guest/main.py)       |
| `just example python-urllib --gateway <fs-root>`                                                                   | 표준 라이브러리 `urllib.request` 로 chat completion 요청                                                      | [소스](python-urllib/guest/main.py)              |
| `just example retention-copy`                                                                                      | 생성한 버퍼의 유지·복사 정책 비교                                                                             | [소스](retention-copy/runner/)                   |
| `just example tensor`                                                                                              | 텐서 커널·SwiGLU·attention work를 `wasm-direct bench`로 측정하고 runtime이 work마다 machine 배치              | [소스](tensor/runner/)                           |
| `just example-web polyverse`                                                                                       | 같은 Rust GUI guest를 브라우저 WebGPU canvas에 표시. 뒤에 `gradient`, `curve`, `pulse` 선택 가능              | [소스](web/polyverse/runner/)                    |
| `just example-web base`                                                                                            | 공통 HTTP 라이브러리의 로컬 서버                                                                              | [소스](web/base/runner/)                         |
| `just example-web block-websocket`                                                                                 | 생성한 디스크 이미지의 WebSocket 블록 I/O 서버                                                                | [소스](web/block-websocket/runner/)              |
| `just example-web converged-browser`                                                                               | 파일 이미지·Rust/Wasm backend를 자동 준비하는 블록 I/O 브라우저 데모                                          | [소스](web/converged-browser/runner/)            |
| `just example-web converged-case`                                                                                  | CNV1 backend와 파일 필터 웹 데모                                                                              | [소스](web/converged-case/runner/)               |
| `just example-web converged-nvme-websocket`                                                                        | Wasm guest와 생성한 파일 이미지로 CNV1 서버 실행                                                              | [소스](web/converged-nvme-websocket/runner/)     |

## Python 예제

`examples/python-<kind>/guest/main.py` 가 guest 입니다. `examples/python/runner`
는 `wasm-direct-python` 인터프리터 이미지 (LLVM lane `polyasm-stage1-llvm`,
`-Zbuild-std=core,alloc`) 와 wasm-direct 를 빌드하고, RustPython 의
`Lib` 를 `lib/python` 에, `contrib/wasm-direct-python/lib` 의 SDK 패키지를
`lib/site` 에, 스크립트 디렉터리를 `programs/<dir>` 에 wasm-direct-fs 저장소로
가져온 다음 `wasm-direct --edma-kind blocking run --namespace python --name run`
으로 실행합니다. 파일·표준 입출력·소켓·시계·난수는 eDMA ring 으로 처리합니다.

`--gateway <fs-root>` 는 실행 전후로 `wasm-direct gateway` 를 시작하고 멈춥니다.
furiosa-llm·OpenAI 프로그램은 `http.client` 로 gateway 의 `/v1/completions`,
`/v1/chat/completions` 에 요청하고, furiosa-smi 프로그램은 polylogy 의
`/polylogy/v1/devices` 에 요청합니다. `<fs-root>` 는 모델 배포 레코드를 담은
wasm-direct-fs 저장소이며, `--gateway-arg` 로 gateway 옵션을 더합니다.

## 1. Rust 결과 확인

```sh
just example polyasm-checksum
just example polyasm-xdp
just example polyasm-atomic
```

각 runner는 guest 를 실행하고 결과를 출력합니다.

## 2. PolyASM 만들기

각 빌드는 별도 대상 디렉터리를 사용해 코드 생성 backend마다 중간 산출물을 따로 보관합니다.

```sh
env CARGO_TARGET_DIR=target/example-polyasm-xdp \
  RUSTFLAGS=-Zcodegen-backend=cranelift \
  cargo +polyasm-stage1 build --locked --offline --release --lib \
  --target polyasm64-unknown-unknown -p wasm-direct-example-polyasm-xdp-guest

env CARGO_TARGET_DIR=target/example-polyasm-atomic \
  RUSTFLAGS=-Zcodegen-backend=cranelift \
  cargo +polyasm-stage1 build --locked --offline --release --lib \
  --target polyasm32-unknown-unknown -p wasm-direct-example-polyasm-atomic-guest

env CARGO_TARGET_DIR=target/example-polyasm-checksum \
  RUSTFLAGS=-Zcodegen-backend=cranelift \
  cargo +polyasm-stage1 build --locked --offline --release --lib \
  --target polyasm32-unknown-unknown -p wasm-direct-example-polyasm-checksum-guest
```

성공하면 각 대상의 `release` 디렉터리에 `.poly` 파일이 생깁니다. 세 소스는 평범한 Rust 이고, runtime placement 가 각 진입 함수를 실행할 machine 을 고릅니다.

## 3. Linux XDP 진입점

[XDP 예제 문서](polyasm-xdp/README.md)는 Rust 진입점과 커널 진입 ABI의 연결을 위에서 아래로 설명합니다.

## GUI 예제

```sh
just example polyverse-palette
just example polyverse-gradient
just example polyverse-curve
just example polyverse-pulse
```

브라우저에서는 `just example-web polyverse` 실행 후 출력된 localhost 주소를 엽니다.
`just example-web polyverse curve`처럼 뒤에 guest 이름을 붙여 고릅니다.

각 네이티브 명령은 guest를 PolyASM으로 빌드하고 실제 GUI 창을 엽니다. 창을 닫으면 종료합니다.
PolyASM 툴체인과 데스크톱 디스플레이가 필요합니다. `--software`는 소프트웨어 GPU를,
`--frames 3`은 3프레임 표시 후 종료를 선택합니다. `--width`와 `--height`로 창 크기를 바꿉니다.

GUI 예제의 guest 는 평범한 Rust 이고, runtime 이 진입 함수를 GPU shader machine 에 배치합니다.

기본 runner 구조는 [hello-world](hello-world), [CXL](cxl), [PolyASM 벤치마크](polyasm-bench)입니다.
