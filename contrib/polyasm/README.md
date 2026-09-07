# PolyASM

PolyASM은 Rust 코드를 여러 machine에서 실행하기 위한 바이트코드입니다.
Rust 툴체인이 `.poly`를 만들고 `wasm-direct`가 실행·AOT 생성·측정을 담당합니다.
사용자 함수는 일반 Rust 함수이며, 명령어를 직접 emit하는 함수로 작성하지 않습니다.

[예제 목록](../../examples/README.md)에서 짧은 `lib.rs` 하나씩 따라갈 수 있습니다.
언어와 설계 원칙의 기준은 [LANG.md](../../LANG.md)입니다.

## 컴파일하고 실행하기

저장소에 연결된 `polyasm-stage1` 툴체인은 Cranelift를,
`polyasm-stage1-llvm`은 LLVM을 사용합니다. 다음 명령은 컴파일 backend도 명시합니다.

```sh
cargo run -p polyasm-examples --features std -- gradient \
  --toolchain polyasm-stage1 --backend cranelift
cargo run -p wasm-direct -- run --machine shader \
  --machine-float r0=0.5 --machine-expect-float r0=0.25 \
  target/polyasm-examples/polyverse_gradient_example.poly
```

툴체인은 `polyasm32-unknown-unknown`과 `polyasm64-unknown-unknown`을 내장
타겟으로 제공합니다. `polyasm-examples`는 XDP에 64비트, 나머지 예제에 32비트
타겟을 사용합니다. `--target`으로 명시할 수 있으며, 최종 `.poly`가 존재하고
컨테이너를 읽을 수 있는지 확인합니다.

## 컴파일 시점에 조건 요구하기

함수 자체를 증명 대상으로 전달합니다.

```rust
use polyasm::property::{Accelerator, arch, require_always};

require_always::<Accelerator, arch::Gpu, _>(polyasm_entry);
```

`Always`는 사용자가 구현하는 trait이 아닙니다. 컴파일러가 지정된 함수·클로저의
코드와 요청한 아키텍처를 검사합니다. `require_statement`는 하나의 식에 같은
조건을 요구합니다. 지원 조건을 충족하지 못하면 컴파일 오류가 발생합니다.

최종 monomorphization 검증도 실행되도록 예제의 증명 함수는 PolyASM 타겟에서
실제 codegen 대상이 됩니다. `cargo check`나 `rlib` 생성만으로 최종 `.poly`
생성과 실행까지 검증했다고 판단하지 않습니다.

[eBPF 증명 설명](docs/ebpf-eligibility.md),
[승인되는 코드 읽기](docs/ebpf-eligible.md),
[거부 원인 읽기](docs/ebpf-ineligible.md)에서 이어집니다.

## Machine과 산출물

`wasm-direct build --machine TARGET input.poly`가 타겟 산출물을 만듭니다.
`run`은 실행하며, `bench`는 측정값을 `PERF.csv`에 기록합니다. 타겟 선택과
실제 실행 가능한 명령 범위는 각 machine의 구현에 따릅니다.

| 구성 | 담당 |
| --- | --- |
| `polyasm-format` | 명령·operand·레지스터·컨테이너 형식 |
| `polyasm` | 바이트코드 모델과 컴파일러 증명 API |
| `polytime-core` | Emitter, Machine, Plugin, Guard 계약 |
| `polytime-backend-jit` | 분석한 명령을 해당 machine으로 전달 |
| `polytime-machine-ebpf`, `polytime-machine-linux` | eBPF 생성과 Linux verifier·XDP 실행 |
| `polytime-machine-ubpf` | 독립 Rust eBPF 실행기 |
| `polytime-machine-verilog` | FPGA 보드별 HDL과 원자적 연산 실행 |
| `polytime-machine-host` | CPU별 네이티브 코드 생성 |
| [polytime-machine-qemu](../polytime-machine-qemu/README.md) | CPU VM·Linux·베어메탈 구동 |
| [polytime-machine-shader](../polytime-machine-shader/README.md) | WGSL 생성과 native/web wgpu 실행 |
| [polyverse](../polyverse/README.md) | wgpu 렌더링과 창·canvas 표시 |

GPU 화면은 다음 명령으로 표시합니다. `--gui-engine polyverse`도 같은 엔진을
선택합니다. `wasm-direct`의 `polyverse` feature는 기본 활성화되어 있습니다.

```sh
cargo run -p wasm-direct -- run --gui \
  target/polyasm-examples/polyverse_gradient_example.poly
```

## 실행 근거

Linux와 독립 uBPF 공식 테스트의 검증 범위는
[CONFORMANCE.md](../polytime-machine-ubpf/tests/CONFORMANCE.md)에 있습니다.
전체 공식 suite가 통과한 상태는 아닙니다. 커널 통과, 독립 VM 통과, 미구현,
skip을 각각 기록합니다.

GPU 예제의 [검증 도구](../polyasm-examples/README.md)는 실제 게스트 컴파일,
compute 결과, fragment 픽셀, 브라우저 WebGPU와 canvas를 검사합니다.
소프트웨어 GPU나 CPU QEMU에서 통과한 결과를 물리 CUDA·DPA·FPGA·P4 장치의
실행 또는 성능 근거로 사용하지 않습니다.
