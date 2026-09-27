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
`runner/Cargo.toml`, `runner/src/`로 나눕니다. 예제 루트와 `examples/`
바로 아래에 Rust 소스를 놓지 않습니다. 웹 예제는 `web/<name>/`에 모읍니다.
`web/base/`는 웹 runner가 공유하는 라이브러리입니다.
JavaScript는 웹의 브라우저 코드에만 허용하며 서버·CLI·빌드·검증 runner는
Rust로 작성합니다. 생성 출력과 의존성 캐시는 소스 저장소 밖에 보관합니다.

SQL은 각 예제의 `sql/`에 둡니다. 예제 안의 shell·Python 등 자동화 스크립트는
금지하며 Rust runner 명령으로 구현합니다.

구조 검사: `python3 hack/hygiene/examples.py`

[WebSocket 블록 I/O와 요청 추적](web/block-websocket/README.md)은 브라우저·CLI의
블록 읽기·쓰기·flush를 전용 파일 이미지에 연결하는 기능 검증 예제입니다.

새 PolyASM 예제는 짧은 `lib.rs` 하나로 한 가지 동작만 보여 줍니다. 먼저 평범한 Rust 함수로 결과를 확인하고, 같은 소스를 Cranelift 기반 PolyASM 툴체인으로 컴파일합니다.

## 전체 예제

| 명령 | 설명 | runner |
| --- | --- | --- |
| `just example ai-inference/gpt-oss-120b` | GPT-OSS-120B 디코더를 PolyASM guest 로 RNGD 에 인스턴스화 | [소스](ai-inference/gpt-oss-120b/runner/) |
| `just example polyasm-examples` | 기본 체크섬 데모 및 PolyASM 툴체인 컴파일 실행 | [소스](polyasm-examples/runner/) |
| `just example base` | 공통 clap 설정, guest 빌드와 설정 템플릿 렌더링 | [소스](base/runner/) |
| `just example connectable-connected-experiment` | 생성한 로그로 로컬 connected 실행 실험 | [소스](connectable-connected-experiment/runner/) |
| `just example cxl` | 실제 장치 없이 mmap 수명과 해제 동작 확인 | [소스](cxl/runner/) |
| `just example cxl-experiments` | 소켓 쌍의 왕복 지연 측정 및 CXL 실험 도구 | [소스](cxl-experiments/runner/) |
| `just example furiosa-npu-driver-rngd` | wasm-direct-core 기반 RNGD 커널 드라이버를 빌드하고 QEMU guest 에서 적재 | [소스](furiosa-npu-driver-rngd/runner/) |
| `just example hello-world` | Wasm guest를 빌드하고 기본 작업 실행 | [소스](hello-world/runner/) |
| `just example lakehouse-q6` | 생성한 Parquet 입력으로 Q6 guest 실행 | [소스](lakehouse-q6/runner/) |
| `just example placement-cost` | 변경되는 관계의 조인 배치와 TCP 정확성 확인 | [소스](placement-cost/runner/) |
| `just example placement-cost-parquet` | Parquet 입력 생성, 열 선택과 조인 스냅샷 작성 | [소스](placement-cost-parquet/runner/) |
| `just example placement-online` | 생성한 데이터로 온라인 조인 배치 정책 실행 | [소스](placement-online/runner/) |
| `just example polyasm-atomic` | 원자적 카운터 증가 | [소스](polyasm-atomic/runner/) |
| `just example polyasm-bench` | guest를 빌드하고 native 실행 시간 측정 | [소스](polyasm-bench/runner/) |
| `just example polyasm-checksum` | 기본 문자열 또는 입력 문자열의 체크섬 | [소스](polyasm-checksum/runner/) |
| `just example polyasm-xdp` | 기본 Ethernet 헤더 또는 입력 패킷 필터링 | [소스](polyasm-xdp/runner/) |
| `just example polyverse-curve` | 곡선 shader를 네이티브 GUI 창에 표시 | [소스](polyverse-curve/runner/) |
| `just example polyverse-gradient` | 그라데이션 shader를 네이티브 GUI 창에 표시 | [소스](polyverse-gradient/runner/) |
| `just example polyverse-palette` | RGBA 팔레트를 네이티브 GUI 창에 표시 | [소스](polyverse-palette/runner/) |
| `just example polyverse-pulse` | 펄스 shader를 네이티브 GUI 창에 표시 | [소스](polyverse-pulse/runner/) |
| `just example retention-copy` | 생성한 버퍼의 유지·복사 정책 비교 | [소스](retention-copy/runner/) |
| `just example tensor` | 기본 텐서·신경망·attention 계산 실행 | [소스](tensor/runner/) |
| `just example-web polyverse` | 같은 Rust GUI guest를 브라우저 WebGPU canvas에 표시. 뒤에 `gradient`, `curve`, `pulse` 선택 가능 | [소스](web/polyverse/runner/) |
| `just example-web base` | 공통 HTTP 라이브러리의 로컬 서버 | [소스](web/base/runner/) |
| `just example-web block-websocket` | 생성한 디스크 이미지의 WebSocket 블록 I/O 서버 | [소스](web/block-websocket/runner/) |
| `just example-web converged-browser` | 파일 이미지·Rust/Wasm backend를 자동 준비하는 블록 I/O 브라우저 데모 | [소스](web/converged-browser/runner/) |
| `just example-web converged-case` | CNV1 backend와 파일 필터 웹 데모 | [소스](web/converged-case/runner/) |
| `just example-web converged-nvme-websocket` | Wasm guest와 생성한 파일 이미지로 CNV1 서버 실행 | [소스](web/converged-nvme-websocket/runner/) |

## 1. Rust 결과 확인

```sh
cargo test --locked --offline \
  -p polyasm-examples --all-features --test programs
```

이 시험은 짧은 Ethernet 헤더, 네트워크 바이트 순서, 원자적 순환, 빈 체크섬 버퍼를 포함한 네 가지 동작을 검사합니다.

## 2. PolyASM 만들기

각 빌드는 별도 대상 디렉터리를 사용합니다. 서로 다른 코드 생성 backend의 중간 산출물을 섞지 않기 위해서입니다.

```sh
env CARGO_TARGET_DIR=target/example-polyasm-xdp \
  RUSTFLAGS=-Zcodegen-backend=cranelift \
  cargo +polyasm-stage1 build --locked --offline --release --lib \
  --target polyasm64-unknown-unknown -p polyasm-xdp-example

env CARGO_TARGET_DIR=target/example-polyasm-atomic \
  RUSTFLAGS=-Zcodegen-backend=cranelift \
  cargo +polyasm-stage1 build --locked --offline --release --lib \
  --target polyasm32-unknown-unknown -p polyasm-atomic-example

env CARGO_TARGET_DIR=target/example-polyasm-checksum \
  RUSTFLAGS=-Zcodegen-backend=cranelift \
  cargo +polyasm-stage1 build --locked --offline --release --lib \
  --target polyasm32-unknown-unknown -p polyasm-checksum-example
```

성공하면 각 대상의 `release` 디렉터리에 `.poly` 파일이 생깁니다. 세 소스에는 `require_always` 증명이 있으며, 지원하지 않는 명령이 증명 범위에 들어오면 PolyASM 컴파일 자체가 실패합니다.

## 3. 실제 Linux XDP에서 필터 실행

Linux XDP 시험은 `sudo -n`, `ip`, veth와 커널 eBPF 기능이 필요합니다. 조건이 없으면 건너뛰지 않고 실패합니다.

```sh
cargo test --locked --offline \
  -p polyasm-examples --features std,compiler-tests \
  --test xdp -- --nocapture
```

이 시험은 XDP 예제를 Cranelift로 `.poly`에 컴파일하고, 공개 `wasm-direct build --machine xdp` 명령으로 eBPF를 만든 뒤 IPv4·ARP·IPv6 패킷을 커널에서 실행합니다. 마지막으로 임시 veth에 native XDP link를 붙였다 떼어 냅니다.

eBPF machine 자체의 최소 XDP 경계만 따로 확인하려면 다음 시험을 실행합니다.

```sh
cargo test --locked --offline \
  -p polytime-machine-ebpf --test xdp -- --nocapture
```

[XDP 예제 문서](polyasm-xdp/README.md)는 Rust 진입점과 커널 진입 ABI의 연결을 위에서 아래로 설명합니다.

FPGA atomic 회로의 전체 행렬은 등록된 모든 보드 타겟에서 에뮬레이션·Verilog simulation·합성을 검사합니다.

```sh
cargo test --locked --offline \
  -p polytime-machine-verilog --test atomic
```

## GUI 예제

```sh
just example polyverse-palette
just example polyverse-gradient
just example polyverse-curve
just example polyverse-pulse
```

브라우저에서는 `just example-web polyverse` 실행 후 출력된 localhost 주소를 엽니다.
`just example-web polyverse curve`처럼 같은 네 가지 guest를 선택할 수 있습니다.

각 네이티브 명령은 guest를 PolyASM으로 빌드하고 실제 GUI 창을 엽니다. 창을 닫으면 종료합니다.
PolyASM 툴체인과 데스크톱 디스플레이가 필요합니다. `--software`는 소프트웨어 GPU를,
`--frames 3`은 3프레임 표시 후 종료를 선택합니다. `--width`와 `--height`로 창 크기를 바꿉니다.


GUI 예제는 `Always<Accelerator, arch::Gpu>` 증명을 소스에 표시합니다. 실제 컴파일과 GPU 계산을 함께 검사하려면 다음 명령을 실행합니다. PolyASM 툴체인과 소프트웨어 Vulkan 어댑터가 필요합니다.

```sh
cargo test --locked --offline \
  -p polyasm-examples --features std,compiler-tests --test shaders
```

브라우저의 WebGPU 계산과 canvas 표시도 [같은 예제의 브라우저 시험](../examples/polyasm-examples/runner/README.md#브라우저-webgpu)으로 확인할 수 있습니다.

기본 runner 구조는 [hello-world](hello-world), [CXL](cxl), [PolyASM 벤치마크](polyasm-bench)입니다.
