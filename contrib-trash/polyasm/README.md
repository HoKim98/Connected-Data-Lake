# PolyASM

PolyASM은 Rust 코드를 여러 machine에서 실행하기 위한 바이트코드입니다.
Rust 툴체인이 `.poly`를 만들고 `wasm-direct`가 실행·AOT 생성·측정을 담당합니다.
사용자 함수는 일반 Rust 함수이며, 컴파일러가 명령어를 고릅니다.

[예제 목록](../../examples/README.md)에서 짧은 `lib.rs`를 하나씩 따라갑니다.

## 컴파일하고 실행하기

저장소에 연결된 `polyasm-stage1-llvm` 툴체인은 LLVM을, `polyasm-stage1-cranelift`은
Cranelift를 사용합니다. 예제 컴파일 도구는 두 backend를 모두 받습니다.

```sh
cargo run -p wasm-direct-example-polyasm-examples -- gradient \
  --toolchain polyasm-stage1-llvm --backend llvm
cargo run -p wasm-direct -- run --gui \
  target/polyasm-examples/wasm_direct_example_polyverse_gradient_guest.poly
```

툴체인은 `polyasm32-unknown-unknown`과 `polyasm64-unknown-unknown`을 내장
타겟으로 제공합니다. 예제 컴파일 도구는 XDP에 64비트, 나머지 예제에 32비트
타겟을 사용하고, `--target`으로 다른 타겟을 고릅니다. 도구는 출력 디렉터리의
`.poly`를 읽어 컨테이너 형식을 해석합니다.

## 컴파일 시점에 조건 요구하기

함수 자체를 조건의 대상으로 전달합니다.

```rust
use polyasm::property::{Accelerator, arch, require_always};

require_always::<Accelerator, arch::Gpu, _>(polyasm_entry);
```

`Always`는 컴파일러가 도출하는 auto trait입니다. 컴파일러가 지정된 함수·클로저의
코드와 요청한 아키텍처를 검사하고, 조건을 충족한 코드만 빌드를 마칩니다.
`require_statement`는 하나의 식에 같은 조건을 요구합니다.

예제의 조건 요구 함수는 PolyASM 타겟에서 실제 codegen 대상이 되므로, 최종
monomorphization 단계의 검사도 `.poly` 생성과 함께 실행됩니다. `cargo build`가
그 단계까지 실행합니다.

[eBPF 조건 읽기](docs/ebpf-eligibility.md),
[패킷 필터에서 조건 확인하기](docs/ebpf-eligible.md),
[진단 읽기](docs/ebpf-ineligible.md)로 이어집니다.

## Machine과 산출물

`wasm-direct build --machine TARGET input.poly`가 타겟 산출물을 만듭니다.
`run`은 실행하며, `bench`는 측정값을 `PERF.csv`에 기록합니다. 타겟 선택과
실행 가능한 명령 범위는 각 machine의 구현을 따릅니다.

| 구성                                                            | 담당                                 |
| --------------------------------------------------------------- | ------------------------------------ |
| `polyasm-format`                                                | 명령·operand·레지스터·컨테이너 형식  |
| `polyasm`                                                       | 바이트코드 모델과 컴파일러 조건 API  |
| `polytime-core`                                                 | Emitter, Machine, Plugin, Guard 규약 |
| `polytime-backend-jit`                                          | 분석한 명령을 해당 machine으로 전달  |
| `polytime-machine-ebpf`, `polytime-machine-linux`               | eBPF 생성과 Linux 커널 적재·XDP 실행 |
| `polytime-machine-ubpf`                                         | 독립 Rust eBPF 실행기                |
| `polytime-machine-verilog`                                      | FPGA 보드별 HDL과 원자적 연산 실행   |
| `polytime-machine-host`                                         | CPU별 네이티브 코드 생성             |
| [polytime-machine-qemu](../polytime-machine-qemu/README.md)     | CPU VM·Linux·베어메탈 구동           |
| [polytime-machine-shader](../polytime-machine-shader/README.md) | WGSL 생성과 native/web wgpu 실행     |
| [polyverse](../polyverse/README.md)                             | wgpu 렌더링과 창·canvas 표시         |

GPU 화면은 `wasm-direct run --gui`로 표시합니다. `--gui-engine polyverse`도
같은 엔진을 선택합니다. `wasm-direct`의 `polyverse` feature는 기본으로
켜져 있습니다.
