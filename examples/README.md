# 예제

모든 예제는 `hello-world`처럼 `guest/Cargo.toml`, `guest/src/`,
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

| 예제 | 배우는 내용 | 소스 |
| --- | --- | --- |
| [XDP 패킷 필터](polyasm-xdp/README.md) | 패킷 길이 확인과 IPv4 차단 | [lib.rs](polyasm-xdp/guest/src/lib.rs) |
| [FPGA 원자적 카운터](polyasm-atomic/README.md) | 값을 증가시키며 이전 값 얻기 | [lib.rs](polyasm-atomic/guest/src/lib.rs) |
| [바이트 체크섬](polyasm-checksum/README.md) | 빈 버퍼도 처리하는 반복 | [lib.rs](polyasm-checksum/guest/src/lib.rs) |
| [텐서·큐브·하이퍼큐브](tensor/README.md) | const/generic 타입, specialization, 타일 행렬곱과 Polytime 벤치마크 | [kernels.rs](tensor/guest/src/kernels.rs) |
| [SwiGLU 신경망 추론](tensor/README.md#neural-network-inference) | 가중치 파일, 잔차 계층, 분류 헤드와 추론 측정 | [neural.rs](tensor/runner/src/neural.rs) |
| [Polyverse 그라데이션](polyverse-gradient/README.md) | 곱셈 한 번으로 화면의 색 계산하기 | [lib.rs](polyverse-gradient/guest/src/lib.rs) |
| [Polyverse 곡선](polyverse-curve/README.md) | 양 끝에서 부드러운 색 변화 | [lib.rs](polyverse-curve/guest/src/lib.rs) |
| [Polyverse RGBA 팔레트](polyverse-palette/README.md) | 이름 붙인 색 채널 계산하기 | [lib.rs](polyverse-palette/guest/src/lib.rs) |
| [Polyverse 가운데 띠](polyverse-pulse/README.md) | 조건문 없는 밝기 변화 | [lib.rs](polyverse-pulse/guest/src/lib.rs) |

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

GUI 예제는 `Always<Accelerator, arch::Gpu>` 증명을 소스에 표시합니다. 실제 컴파일과 GPU 계산을 함께 검사하려면 다음 명령을 실행합니다. PolyASM 툴체인과 소프트웨어 Vulkan 어댑터가 필요합니다.

```sh
cargo test --locked --offline \
  -p polyasm-examples --features std,compiler-tests --test shaders
```

브라우저의 WebGPU 계산과 canvas 표시도 [같은 예제의 브라우저 시험](../contrib/polyasm-examples/README.md#브라우저-webgpu)으로 확인할 수 있습니다.

기본 runner 구조는 [hello-world](hello-world), [CXL](cxl), [PolyASM 벤치마크](polyasm-bench)입니다.
