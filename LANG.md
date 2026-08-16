# PolyASM

Converged Programming Language: AI 가 없던 시대에는 **전문화**를 위한 **도구**가 개발됨. AI 시대에선 쓸모없는 **중복 구현**일 뿐. **Language** 로서 통합하면 어떨까? 결과물은 어셈블리지만, 어차피 AI 는 이를 읽을 수 있을 것이고 Rust 와 상호변환도 가능하므로 Language 로 부르겠다.

## 관리 체계

1. 디렉토리: `contrib/polyasm` 및 `contrib/polyasm-*`
2. 모든 crates 는 `std` crate 를 optional feature 로 가져야 한다. 가능한 모든 기능, 함수, 메소드들은 `wasm-direct-core` 의 것을 활용해야 한다. 즉, `std` feature 는 기본적으로 활성화할 수 없고, `std` 없이 모든 기능이 동작해야 하므로 사실상 없어도 된다. 필요 시 `wasm-direct-core` 의 feature 를 활성화하는 수준에서 끝내야 하며, 기능 별로 feature 를 활성화해야 하지 `std` 기능 같은 suite 를 사용할 수 없다.
3. 타겟 우선순위 별로 우선 기능해야 한다.
   1. 1순위 타겟 (반드시 기능): eBPF, XDP, WASM, Rust, Verilog
   2. 2순위 타겟: CUDA (Cranelift->LLVM), DPA
   3. 3순위 타겟: PTX, P4
4. 사용자에게는 반드시 완성된 결과만 보고할 수 있다. 그 어떤 경우에도 중간보고를 하거나 사용자에게 반문할 수 없다. 사용자는 모든 것을 알고 있고, 완벽한 구현이 가능하다는 점도 알고 있으므로, 그 어떤 경우에도 포기할 수 없다. 작업은 완성되기 전까지 절대 중단할 수 없다.
5. `apt` 등을 통해 필요한 패키지를 자유롭게 설치할 수 있다. 단, 새로운 공급자를 등록할 수는 없다. 즉, 현재의 공급자들이 제공하는 패키지들은 신뢰할 수 있다.
6. `sudo` 를 활용할 수 있다.
7. `Cargo.toml` 에 새로운 패키지와 crate 를 등록할 수 있는데, 반드시 정렬 상태를 유지해야 한다. `Cargo.toml` 작업 전 반드시 해당 파일을 정독하여 수정 방법을 숙지해야 한다.
8. 프로그래밍은 반드시 `wasm-direct-core` 의 문법과 스타일과 동일하게 해야 한다. 주석 작성법, 명명법, 추상화 방법, 메소드 정렬, mod 정렬 등 모든 관점에서. 특히, 정렬 방법은 반드시 숙지해야 한다.
9. `git` 을 그 어떤 경우에도 사용할 수 없다. 읽기 모드로도 활용할 수 없다.
10. `*.rs` 는 독립적인 테스트가능한 단위로 구분해야 한다. 즉, 한 `.rs` 의 수정이 다른 `.rs` 에도 영향을 미치고 있다면 반드시 해당 `.rs` 를 리팩토링해 관계성을 끊어낼 수 있도록 처음부터 다시 작성해야 한다. 관계가 복잡해 여러 파일들에 영향을 주고 있다면, 처음부터 설계와 추상화가 잘못된 것이므로 모든 코드를 처음부터 다시 작성해야 한다. 이때 문법과 스타일을 다시 한번 숙지해야 한다.
11. context 압축하거나 사용자가 새 명령을 전달할 때마다 `LANG.md` 파일을 처음부터 다시 정독해야 한다. 작업은 그 다음에 재개한다.
12. 사용자의 준수조건은 반드시 지켜야 한다. 사용자의 준수조건들은 그 어떠한 모순도 없는 완벽한 설계다. `LANG.md` 또한 완벽한 명세다.
13. `LANG.md` 파일은 그 어떠한 경우에도 수정하거나 삭제할 수 없다.
14. `polyasm` 은 그 자체로 실행할 수 있는 바이트코드이자 언어 역할도 겸한다. 즉, Rust 에겐 `polyasm-unknown-unknown` target 으로 존재해야 하므로 rust 용 target 을 구현해야 한다. 그 반대 방향 트랜스컴파일도 가능하여 실행가능한 단일 Rust 소스 파일로도 작성할 수 있어야 한다. `polytime` CLI 를 만들어 마치 `wasmtime` 처럼 `.poly` 를 실행할 수 있어야 한다. eBPF, DPA 등 오프로딩가능한 메소드는 Cost 계산을 기준으로 최대한 오프로딩해야 하며, 그 방정식은 `paper-indis-2026` 에서 제시되었다. 모든 JIT/AOT 는 `cranelift` 를 활용해 구현해야 하며, LLVM 이 필요한 경우 `cranelift -> LLVM` 브릿지를 구현해 번역한다. `eBPF` 의 경우 메모리 가드 없이 native 속도로 동작해야 하며, kernel-space 와 userspace 중 어디에서 돌릴지는 `trait Always<LinuxSafe>` 등의 여부에 따라 결정한다. 오프로딩할 수 없는 fallback 파트는 `wasm32-unknown-unknown` 으로 컴파일해야 하며, `wasmtime` 등 외부 런타임은 절대 활용할 수 없다.
15. Cost 방정식은 교체할 수 있어야 한다. 즉, `Cost` trait 로서 정의되고 사용되어야 한다. 기본값으로 `paper-indis-2026` 의 방정식을 사용한다. Cost 방정식의 선택은 `polytime` CLI 의 argument 로 입력받아야 하며, 여기서 기본값을 설정할 수 있다.
16. `.poly` 는 바이트코드 형식만 존중한다. 즉, human-readable 을 신경 쓸 필요는 없다. 어차피 Rust 로 복원할 수 있기 때문이다. 다만 디버깅에 필요하거나 핵심 목적인 `AI-readable` 을 충족하기 위해서 디셈블러, 디버거 등을 자유롭게 구현해 활용하라. 테스트를 위한 추가 기능에는 외부 라이브러리들을 활용할 수 있다. 반대로 메인 코드는 `wasm-direct-core` 및 준-core 라이브러리 (예: `indexmap`) 들만 활용할 수 있으며, `libc` 또한 활용할 수 없다.
17. 동적 링킹 기능은 필요하지 않다. `eDMA` 와 `epipe` 가 이를 대체한다.
18. `wasm-direct-core` 의 기능은 필요 시 확장하거나 추가할 수 있다. `libc` 를 활용할 수 있는 유일한 공간이다. 다만 대부분의 기능은 이미 존재하고 잘 작동하므로, 정말로 수정이 필요한 지 스스로 엄밀한 판단을 내린 다음 추진해야 한다.
19. 프로그래밍보다 중요한 것이 `wasm-direct-core` 의 문법과 스타일을 존중하고 준수하는 것이다.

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
4. 그래프 단위 오프로딩: `cranelift` 의 독특한 그래프 기반 최적화 기법 덕분에, 어느 로직이 eBPF 등 다른 target 으로 전환할 수 있는지를 알 수 있다. 다시 말해, 특정 로직은 메모리 검사를 할 필요 없이 정적 검사를 해도 된다는 뜻이다. 이를 Rust 의 `auto trait` 문법으로 치환해, `trait Always<StaticMemory>` 및 `trait Always<StaticMemoryUpper>` 등의 방식으로 Rust 컴파일 단계에서 잡아낸다. 이를 통해 개발자 혹은 AI 는 어떤 로직이 고성능으로 동작할 수 있는지 차근차근 증명하면서 최적화할 수 있다. `trait Always<T>` 는 `auto trait` 이므로 당연히 메소드를 가지지는 못 하며, `trait Send` 나 `trait Sync` 처럼 사용할 수 있다.
5. `no_std`: `core` 및 `alloc` crate 만 사용할 수 있다. 오프로딩/최적화가 필요한 지점에선 `malloc` 을 사용하는 지점에 `trait Always<StaticMemory>` 가 깨진다.
6. `hint`: 3종류의 다양한 힌트가 정적 컴파일 뿐만 아니라 clock-wise 컴파일과 JIT-like 데이터 기반 최적화를 기본으로 지원한다. 사용자는 최적화하고 싶은 부분을 `wrap fn` 으로 감싸기만 하면 된다. 최적화 수준은 역시 `trait Always<T>` 로 제공된다.

## 컴파일러 Spec 준수조건

1. 독자적 바이트코드 (어셈블리)
2. WASM 으로의 변환은 가능하나, 그 역은 성립하지 않음
3. eBPF/Verilog 로의 변환은 조건 충족 시 가능. 가령, 특정 함수/메소드에 float 연산이 존재하지 않는 등 eBPF spec 조건을 준수하는 경우에만 eBPF 로 트랜스컴파일이 가능하며, 이는 `trait Always<EBPF>` auto trait 으로 그 충족 여부를 확인할 수 있음.
4. Rust 로의 상호 변환이 가능: Rust target 이 존재해야 하며, 바이트코드를 다시 Rust target 으로 변환할 수 있어야 함. 변수명 등 자잘한 부분도 바이트코드에 내장된 디버깅 정보를 활용해 복원할 수 있어야 하는데, release profile 에선 디버깅 정보가 없어지므로 이는 debug profile 등에서 유효함. `wasm` 등에서 통상적으로 행하는 디버깅 정보 번들링을 따르면 된다.
5. 컴파일러는 반드시 cranelift 를 활용해 만들 것. LLVM 은 금지된다.
6. 반드시 Rust 만을 이용해서 개발할 것. asm 이 필요하면 `asm!` 등 Rust 가 지원하는 매크로를 활용할 것.
7. x86_64, aarch64, RISC-V 아키텍처에서 동작할 수 있어야 함.
8. C/C++ source 에서 컴파일이 가능해야 함. Rust 와 달리 역방향 트랜스컴파일을 반드시 지원할 필요는 없으나, `#include` 등을 포함해 최대한 복원 가능해야 함.
9. 컴파일러 개발 시 Cranelift 의 철학, 특히 그래프 꼴로 flow 를 구성해 독특한 패턴 매칭을 통해 최적화한다는 개념을 반드시 활용해야 함. 물론 이는 학술적 기여점이 아니라 구현 디테일임.
10. FERIVer 의 접근법보다 성능이 우수해야 한다: https://arxiv.org/pdf/2504.05284
11. `hint`: 힌트를 3종류로 구분한다. (1) `machine hint` 는 static & predictable hint, (2) `compiler hint` 는 dynamic & predictable hint, (3) `runtime hint` 는 dynamic & unpredictable hint 이다. 각각 clock 수준 최적화/동기화, 분기 수준 최적화, JIT 유사 최적화를 담당한다. 특히, `machine hint` 는 `trait Always<StaticClock>` 을 만족시키기 위한 필수 조건으로, FPGA 등 반도체로 이식하기 위해 클록을 계산할 수 있어야 하기 때문이다. `compiler hint` 는 Rust 등 일반적인 시스템 프로그래밍 언어의 `likely` 같은 기능. `runtime hint` 는 `opentelemetry` 등을 통해 수집된 텔레메트리 정보 등을 반영해 hint 를 자동 적용하는 기능.
12. `FPGA` 의 경우 기판마다 별도의 `target` 을 가져야 한다. 명령어 별 clock time 이 다 다르고, 특히 atomic 연산자에 대한 구현이 다르기 때문이다. FPGA 의 특성상 atomic 연산은 항상 구현되어야 한다.
13. Cloud-native: 메트릭 및 텔레메트리 정보는 prometheus 등 외부로부터, 혹은 kprobe 등을 통해 아래로부터 공급될 수 있는데, 일원화된 접근이 가능해야 한다. opentelemetry 는 중계기일 뿐, 이를 프로토콜로 활용할 수는 없다. K8S 의 DRA 등의 기능을 통해 FPGA, DPU, GPU, CXL 등 이기종 장치들이 들어올 것이므로, 이를 고려해 오프로딩 체계를 개발해야 한다.
14. `Always` trait 은 `auto trait Always<T, Arch=[current], ...{필요시}> {}` 형식이다.
15. 코드 중복이 발생하는 부분은 `macro` 를 정의해 대체하라. 코드는 짧을수록 좋다.
16. 컴파일러는 Rust 툴체인에 결합되어야 한다. `runner.sh` 등 쉘스크립트 같은 방법은 툴체인 결합으로 전혀 인정되지 않는다.
17. 두 함수 및 closure 간 정적(const)/런타임(!const) tick 비교가 가능해야 한다. 이를 사용자가 직접 사용할 수 있도록 함수 형태로 제공해야 하며, `Always<StaticClock>` 인 두 함수 간의 비교를 통한 분기 시엔 더 느린 쪽은 아예 실행이 안 되는 등의 컴파일 조치가 당연히 단행돼야 한다.
18. `let a = 42; let b = &a as *const i32; let c = unsafe { *b };` 등의 코드도 eBPF 등의 타겟으로 컴파일되어야 한다.
19. closure, stmt, fn 별로 `Always` trait 가 자동 구현되어야 한다.
20. `trait Always` 를 통해 메모리 안정성, 즉 잘못된 메모리 접근이 절대 발생할 수 없는 구간에 대해선 Wasm 실행 환경에서도 메모리 보호 기능을 제거할 수 있다. 이를 통한 성능 향상 효과를 관측해야만 한다.
21. Verilog 에뮬레이터는 그 어떠한 외부 라이브러리를 사용하지 않고 직접 개발해야 한다. 해당 런타임이 제대로 동작하는지 검증하는 내부 테스트 코드에선 다른 도구를 활용할 수 있다. 엄밀한 테스트 코드 세트를 통과하여 그 자체로서 훌륭한 에뮬레이터여야 한다.
22. eBPF userland runtime 은 그 어떠한 외부 라이브러리를 사용하지 않고 직접 개발해야 한다. 해당 런타임이 제대로 동작하는지 검증하는 내부 테스트 코드에선 다른 도구를 활용할 수 있다. 엄밀한 테스트 코드 세트를 통과하여 그 자체로서 훌륭한 런타임이어야 한다.
23. `polytime` 은 하나의 `.poly` 바이트코드를 여러가지 장치에 가장 최적화된 방식으로 자동 배치하는 기능을 포함해야 한다. 즉, 한 바이트코드 (게스트 프로세스) 가 eBPF (Kernel/User), Verilog, Wasm 등 다양한 환경을 모두 활용해 가장 최고의 성능을 내어야 한다.
24. Connected Data Lake 논문 시나리오, epipe 시나리오가 eBPF, Verilog, Wasm 등 다양한 기기에서 동작할 수 있어야 한다.
25. eBPF 조건이 달성되는 경우와 그렇지 않은 경우를 별도 docs md 로 친절하게 튜토리얼로 설명하라. README.md 에선 이를 링크하라.
26. `Send`, `Sync` trait 처럼 조건 미충족시 특별한 에러 메세지를 띄우도록 하라.
27. `polyasm-unknown-unknown` 바이트코드는 Little Endian, Big Endian 인지 정의하지 않았다. 즉, byte 캐스팅은 반드시 명시적인 endian 제시를 통해서만 가능하며, 그 외의 모든 시도는 컴파일 시점에서 에러로 규정되어야 한다. Native Endian 은 지원하지 않는다. 바이트코드 자체에는 `wasm32-unknown-unknown` 과 같은 endian 으로 저장한다.
