# PolyASM

Converged Programming Language: AI 가 없던 시대에는 **전문화**를 위한 **도구**가 개발됨. AI 시대에선 쓸모없는 **중복 구현**일 뿐. **Language** 로서 통합하면 어떨까? 결과물은 어셈블리지만, 어차피 AI 는 이를 읽을 수 있을 것이고 Rust 와 상호변환도 가능하므로 Language 로 부르겠다.

## 언어 Spec 준수조건

1. H/W-friendly
2. WASM-compatible
3. eBPF: partially compatible
4. Verilog: partially compatible
5. PTX: partially compatible: CUDA 등 중간 언어를 경유할 수 있음
6. DPU: partially compatible: NVIDIA BlueField 의 DRA, P4 등 중간 언어를 경유할 수 있음

## Wasm 과의 차이점

1. 고정된 가상 페이지를 선형 게스트 메모리로 사용: `ePipe` 논문은 `H3` 논증을 통해 페이지 pinning 없이는 user-level 에서 zero-copy 를 구현할 방법이 없음을 증명했다.
2. `export`, `import` 삭제: 대신, `epipe` 및 `eDMA` 관련 `syscall`-like 기능으로 축소한다. 이를 통해 ABI 파편화를 예방하지만, `libc` 호환성도 포기한다. 어차피 임베디드 호환성이 주요 고려사항이고, AI 가 코딩하는 세계를 가정하였으므로 문제되지 않는다고 생각한다.
3. 고성능과 이식성을 모두 고려: 이식성을 위해 고성능을 포기할 수 없다. 반대로, 고성능을 위해 이식성을 포기할 수도 없다. `eDMA` 와 `epipe` 는 이식성을 위한 최대한의 설정이다.
4. 그래프 단위 오프로딩: `cranelift` 의 독특한 그래프 기반 최적화 기법 덕분에, 어느 로직이 eBPF 등 다른 target 으로 전환할 수 있는지를 알 수 있다. 다시 말해, 특정 로직은 메모리 검사를 할 필요 없이 정적 검사를 해도 된다는 뜻이다. 이를 Rust 의 `auto trait` 문법으로 치환해, `trait Always<StaticMemory>` 및 `trait Always<StaticMemoryUpper>` 등의 방식으로 Rust 컴파일 단계에서 잡아낸다. 이를 통해 개발자 혹은 AI 는 어떤 로직이 고성능으로 동작할 수 있는지 차근차근 증명하면서 최적화할 수 있다.
5. `no_std`: `core` 및 `alloc` crate 만 사용할 수 있다. 오프로딩/최적화가 필요한 지점에선 `malloc` 을 사용하는 지점에 `trait Always<StaticMemory>` 가 깨진다.
6. `hint`: 3종류의 다양한 힌트가 정적 컴파일 뿐만 아니라 clock-wise 컴파일과 JIT-like 데이터 기반 최적화를 기본으로 지원한다. 사용자는 최적화하고 싶은 부분을 `wrap fn` 으로 감싸기만 하면 된다. 최적화 수준은 역시 `trait Always<T>` 로 제공된다.

## 컴파일러 Spec 준수조건

1. 독자적 바이트코드 (어셈블리)
2. WASM 으로의 변환은 가능하나, 그 역은 성립하지 않음
3. eBPF/Verilog 로의 변환은 조건 충족 시 가능. 가령, 특정 함수/메소드에 float 연산이 존재하지 않는 등 eBPF spec 조건을 준수하는 경우에만 eBPF 로 트랜스컴파일이 가능하며, 이는 `trait Always<EBPF>` auto trait 으로 그 충족 여부를 확인할 수 있음.
4. Rust 로의 상호 변환이 가능: Rust target 이 존재해야 하며, 바이트코드를 다시 Rust target 으로 변환할 수 있어야 함. 변수명 등 자잘한 부분도 바이트코드에 내장된 디버깅 정보를 활용해 복원할 수 있어야 하는데, release profile 에선 디버깅 정보가 없어지므로 이는 debug profile 등에서 유효함. 원본 소스코드를 그대로 저장한 다음, 실행 PC 에 해당하는 코드 위치를 기록하면 됨.
5. 컴파일러는 반드시 cranelift 를 활용해 만들 것. LLVM 은 금지된다.
6. 반드시 Rust 만을 이용해서 개발할 것. asm 이 필요하면 `asm!` 등 Rust 가 지원하는 매크로를 활용할 것.
7. x86_64, aarch64, RISC-V 아키텍처에서 동작할 수 있어야 함.
8. C/C++ source 에서 컴파일이 가능해야 함. Rust 와 달리 역방향 트랜스컴파일을 반드시 지원할 필요는 없으나, `#include` 등을 포함해 최대한 복원 가능해야 함.
9. 컴파일러 개발 시 Cranelift 의 철학, 특히 그래프 꼴로 flow 를 구성해 독특한 패턴 매칭을 통해 최적화한다는 개념을 반드시 활용해야 함. 물론 이는 학술적 기여점이 아니라 구현 디테일임.
10. FERIVer 의 접근법보다 성능이 우수해야 한다: https://arxiv.org/pdf/2504.05284
11. `hint`: 힌트를 3종류로 구분한다. (1) `machine hint` 는 static & predictable hint, (2) `compiler hint` 는 dynamic & predictable hint, (3) `runtime hint` 는 dynamic & unpredictable hint 이다. 각각 clock 수준 최적화/동기화, 분기 수준 최적화, JIT 유사 최적화를 담당한다. 특히, `machine hint` 는 `trait Always<StaticClock>` 을 만족시키기 위한 필수 조건으로, FPGA 등 반도체로 이식하기 위해 클록을 계산할 수 있어야 하기 때문이다. `compiler hint` 는 Rust 등 일반적인 시스템 프로그래밍 언어의 `likely` 같은 기능. `runtime hint` 는 `opentelemetry` 등을 통해 수집된 텔레메트리 정보 등을 반영해 hint 를 자동 적용하는 기능.
12. `FPGA` 의 경우 기판마다 별도의 `target` 을 가져야 한다. 명령어 별 clock time 이 다 다르고, 특히 atomic 연산자에 대한 구현이 다르기 때문이다. FPGA 의 특성상 atomic 연산은 항상 구현되어야 한다.
