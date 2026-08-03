다음 학술 프로젝트에 어울리는 제목과 프로젝트 제목 (GitHub용) 을 각각 선정하라.

## 개요

Converged Programming Language: AI 가 없던 시대에는 **전문화**를 위한 **도구**가 개발됨. AI 시대에선 쓸모없는 **중복 구현**일 뿐. **Language** 로서 통합하면 어떨까? 결과물은 어셈블리지만, 어차피 AI 는 이를 읽을 수 있을 것이고 Rust 와 상호변환도 가능하므로 Language 로 부르겠다.

## 언어 Spec 준수조건

1. H/W-friendly
2. WASM-compatible
3. eBPF: partially compatible
4. Verilog: partially compatible
5. PTX: partially compatible: CUDA 등 중간 언어를 경유할 수 있음
6. DPU: partially compatible: NVIDIA BlueField 의 DRA, P4 등 중간 언어를 경유할 수 있음

## 컴파일러 Spec 준수조건

1. 독자적 바이트코드 (어셈블리)
2. WASM 으로의 변환은 가능하나, 그 역은 성립하지 않음
3. eBPF/Verilog 로의 변환은 조건 충족 시 가능. 가령, 특정 함수/메소드에 float 연산이 존재하지 않는 등 eBPF spec 조건을 준수하는 경우에만 eBPF 로 트랜스컴파일이 가능.
4. Rust 로의 상호 변환이 가능: Rust target 이 존재해야 하며, 바이트코드를 다시 Rust target 으로 변환할 수 있어야 함. 변수명 등 자잘한 부분도 바이트코드에 내장된 디버깅 정보를 활용해 복원할 수 있어야 하는데, release profile 에선 디버깅 정보가 없어지므로 이는 debug profile 등에서 유효함.
5. 컴파일러는 반드시 cranelift 를 활용해 만들 것. LLVM 은 금지된다.
6. 반드시 Rust 만을 이용해서 개발할 것. asm 이 필요하면 `asm!` 등 Rust 가 지원하는 매크로를 활용할 것.
7. x86_64, aarch64, RISC-V 아키텍처에서 동작할 수 있어야 함.
8. C/C++ source 에서 컴파일이 가능해야 함. Rust 와 달리 역방향 트랜스컴파일을 반드시 지원할 필요는 없으나, `#include` 등을 포함해 최대한 복원 가능해야 함.
9. 컴파일러 개발 시 Cranelift 의 철학, 특히 그래프 꼴로 flow 를 구성해 독특한 패턴 매칭을 통해 최적화한다는 개념을 반드시 활용해야 함. 물론 이는 학술적 기여점이 아니라 구현 디테일임.
10. FERIVer 의 접근법보다 성능이 우수해야 한다: https://arxiv.org/pdf/2504.05284
