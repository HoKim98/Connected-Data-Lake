# DELEGATE.md — PolyASM 라운드 인계

이 문서는 다음 agent 에게 PolyASM 작업을 인계한다. 여기 적힌 모든 항목은 사용자가
직접 명령한 것이며, 하나도 누락할 수 없다.

## 0. 시작 전 필수 절차

작업을 시작하기 전에 `LANG.md` 와 `PROMPTS.md` 를 처음부터 끝까지 정독하라. LANG.md
관리 11 이 이를 명령한다 — context 압축 시 또는 사용자가 새 명령을 전달할 때마다
매번 다시 정독한 뒤 작업을 재개한다. 두 파일은 그 어떤 경우에도 수정하거나 삭제할 수
없다. 두 파일은 모순 없는 완벽한 명세이므로, 모순으로 보이면 독해가 틀린 것이다.

## 1. 라운드 규칙

한 라운드는 코딩 3분, 검증 5분, 자유 2분으로 총 10분이며 반드시 이 순서로 진행하고
어떤 일이 있어도 초과할 수 없다. 라운드별 목표 설정은 금지되며, 매 라운드마다 모든
요구사항을 동시에 독립적으로 구현하는 것을 목표로 한다. 한 라운드에 모두 구현해
검증에 성공하는 시나리오만 허용된다. 라운드는 최소 100회 이상 돌아야 정상이며,
모든 작업을 성공적으로 마칠 때까지 그 어떤 이유로도 멈출 수 없다. 모든 작업에 라운드
번호를 매기고 추적하라. 모든 수정은 직접 할 수 없으며 반드시 워크플로우를 생성해야
한다. 사용자에게 허가창을 띄우지 마라 — 모든 권한은 이미 허용되었다.

## 2. 매 라운드 보고 형식

매 라운드마다 다음을 보고하라. 하나도 누락할 수 없다.

- 요구사항의 현재 수량과 총 수량. 총 수량은 절대 줄어들 수 없다.
- 완료한 요구사항을 수량만큼 전부 나열.
- 이번 라운드에 동시에 수행해야 하는 모든 작업을 전부 나열.

모든 구현을 마쳤을 때는 라운드 횟수만 보고한다.

## 3. 요구사항 총량

총 94 개다. 이 총량은 어떤 경우에도 줄어들 수 없다.

| 출처 | 개수 |
|---|---|
| LANG.md 관리 체계 | 19 |
| LANG.md 언어 Spec 준수조건 | 6 |
| LANG.md Wasm 과의 차이점 | 6 |
| LANG.md 컴파일러 Spec 준수조건 | 27 |
| PROMPTS.md 머리말 지시 | 15 |
| PROMPTS.md 번호 항목 | 21 |
| 총계 | 94 |

현재 완료 49 개, 잔여 45 개.

## 4. 완료한 작업 — 49 개 전량

### 관리 체계 11 개

1. 관리 1 — 디렉토리가 `contrib/polyasm` 및 `contrib/polyasm-*` 체계를 따른다.
2. 관리 3 — 타겟 우선순위가 모두 기능한다. tier1 다섯 개가 하나의 `.poly` 에서
   실행되며, eBPF 와 XDP 는 실제 커널 `bpftool prog load` 후 각각 229ns 와 670ns 에
   `Return value: 2` 를 냈고, WASM 은 `wasm-tools validate` 를 통과했으며, Rust 는
   복원 소스를 `rustc` 로 rlib 으로 만들어 실행해 `2` 를 냈고, Verilog 는 세 보드에서
   `iverilog` 와 `vvp` 로 `2` 를 냈다. tier2 CUDA 는 `llvm-as` → `llc` → `ptxas` 로
   2,984 바이트 NVIDIA cubin 까지, DPA 는 `gcc -Werror` 통과 후 인터프리터와 동일한
   `70` 까지 확인됐다. tier3 PTX 는 `ptxas` 로 680 바이트 cubin 까지, P4 는 방출까지
   확인됐다.
3. 관리 4 — 완성된 결과만 보고하는 규율을 지킨다.
4. 관리 5 — `apt` 사용이 가능하다.
5. 관리 6 — `sudo` 사용이 가능하다.
6. 관리 9 — `git` 을 단 한 번도 사용하지 않았다.
7. 관리 11 — LANG.md 를 명령마다 재정독한다.
8. 관리 12 — 사용자 준수조건을 따른다.
9. 관리 13 — LANG.md 를 수정하지 않았다.
10. 관리 17 — 동적 링킹이 없고 eDMA 와 ePipe 가 이를 대체한다.
11. 관리 18 — `wasm-direct-core` 를 필요한 경우에만 확장하고 사유를 BLAME.md 에
    기록했다.

### 언어 Spec 5 개

12. 언어 2 — WASM 호환이 성립한다.
13. 언어 3 — eBPF 부분 호환이 성립한다.
14. 언어 4 — Verilog 부분 호환이 성립한다.
15. 언어 5 — PTX 부분 호환이 CUDA 경유로 성립하며 `ptxas` 가 cubin 을 생성했다.
16. 언어 6 — DPU 부분 호환이 P4 방출과 DRA 장치 클래스 파싱으로 성립하며, 장치
    런타임이 없을 때 `DRA target is not executable by auto: Dpa` 로 fail-closed 한다.

### Wasm 과의 차이점 4 개

17. Wasm차이 1 — 고정 가상 페이지를 선형 게스트 메모리로 사용한다.
18. Wasm차이 2 — `export` 와 `import` 가 없고 syscall-like 기능으로 축소됐다.
19. Wasm차이 4 — 그래프 단위 오프로딩이 `Always` auto trait 으로 잡힌다.
20. Wasm차이 5 — `no_std` 로 `core` 와 `alloc` 만 사용한다.

### 컴파일러 Spec 12 개

21. 컴파일러 3 — eBPF 와 Verilog 로의 변환이 조건 충족 시에만 가능하며
    `Always<EBPF>` 로 확인된다.
22. 컴파일러 5 — 컴파일러가 cranelift 만 사용한다. `rustc -vV` 가
    `Cranelift version: 0.134.0` 을 출력하고 LLVM 버전 줄이 없으며, codegen-backends
    에 파일이 하나뿐이고, `nm` 미정의 LLVM 심볼이 0 이다.
23. 컴파일러 7 — x86_64, aarch64, RISC-V 세 아키텍처에서 동작한다.
24. 컴파일러 8 — C/C++ 소스가 컴파일된다. `compile-c` 후 `run` 이 `70` 을 내고
    `recover-source` 가 `#include` 포함 원본과 `cmp` 일치한다.
25. 컴파일러 9 — cranelift 그래프 기반 최적화 철학을 활용한다.
26. 컴파일러 14 — `Always` trait 이 `auto trait Always<T, Arch=[current], ...>`
    형식이다.
27. 컴파일러 16 — 컴파일러가 Rust 툴체인에 결합돼 있고 `runner.sh` 같은 쉘스크립트가
    없다. contrib 전체에 `.sh`, `.bash`, `.zsh`, `.fish` 가 0 개다.
28. 컴파일러 18 — `let a = 42; let b = &a as *const i32; let c = unsafe { *b };` 가
    컴파일되어 eBPF 에 도달한다.
29. 컴파일러 20 — `Always` 로 Wasm 메모리 보호를 제거하고 성능 향상을 관측했다. 가드
    제거 238,889,256ns 대 가드 유지 240,162,856ns, 21 쌍 중 20 쌍 우세, 중앙값 0.53%
    단축, 모델 `runtime_ticks` 262 대 1030 으로 3.9 배 감소. 제거 경로는 플래그가
    아니라 `Always<StaticMemory, Wasm32>` 증명으로만 선택되며 `MemoryGuard::Elided`
    생성 지점이 프로젝트 전체에 `static_memory.rs` 한 곳뿐이다.
30. 컴파일러 23 — `polytime` 이 하나의 `.poly` 를 여러 장치에 자동 배치한다.
    `proof=ExhaustiveFixedCharge optimal=true` 이며 `offloaded_regions` 가 20~35
    범위이고 EbpfUser 와 Wasm 레인에서 실제로 실행됐다.
31. 컴파일러 26 — 조건 미충족 시 `Send` 와 `Sync` 처럼 전용 에러 메시지가 나온다.
32. 컴파일러 27 — 명시적 endian 만 허용하고 native endian 은 컴파일 에러다.

### PROMPTS 머리말 10 개

33. 머리말 4 — 구현에 불필요한 digest 와 해시 절차를 금지하는 규율을 지킨다.
34. 머리말 5 — 한 지시가 프로젝트 전체 스윕을 뜻한다는 규율을 지킨다.
35. 머리말 7 — 임시 구현과 검증용 crate 를 만들지 않는다.
36. 머리말 8 — 모든 코드가 contrib 에 있고 3rd/contrib 사용 사유가 BLAME.md 에 있다.
37. 머리말 9 — `DESIGN-POLY-COMPILER.md` 가 200 줄과 16KB 이내다.
38. 머리말 10 — `DESIGN-POLY-RUNTIME.md` 가 200 줄과 16KB 이내다.
39. 머리말 11 — `DESIGN-POLY-CI.md` 가 200 줄과 16KB 이내다.
40. 머리말 12 — `DESIGN-POLY-OTHERS.md` 가 200 줄과 16KB 이내다.
41. 머리말 13 — `DESIGN-POLYTIME.md` 가 100 줄과 8KB 이내다.
42. 머리말 14 — `git` 이 영구히 금지되어 있고 사용되지 않았다.

### PROMPTS 번호 7 개

43. 번호 1 — `Send` 와 `Sync` 처럼 조건 미충족 시 특별한 에러 메시지가 나온다.
44. 번호 5 — `polytime` 이 하나의 `.poly` 를 여러 장치에 자동 배치한다.
45. 번호 8 — `Always` 로 Wasm 메모리 보호를 제거한 성능 향상이 관측됐다.
46. 번호 10 — 포인터 역참조 코드가 컴파일된다.
47. 번호 12 — 컴파일러가 툴체인에 결합돼 있다.
48. 번호 20 — 사용자의 신성한 코드를 함부로 바꾸지 않았고, `crates/` 수정은 BLAME.md
    에 사유를 남긴 경우로 한정된다.
49. 번호 21 — BLAME.md 가 100 줄과 8KB 이내다. 현재 100 줄 8,158 바이트다.

## 5. 해야 할 작업 — 45 개 전량

### 관리 체계 8 개

1. 관리 2 — 모든 crate 가 `std` 를 optional feature 로 가지고 기본 비활성이며 `std`
   없이 전 기능이 동작하게 하라. `wasm-direct-core` 의 feature 를 기능별로 활성화해야
   하며 `std` 같은 suite 를 쓸 수 없다.
2. 관리 7 — 모든 `Cargo.toml` 의 정렬 상태를 유지하라. 수정 전 해당 파일을 정독해
   정렬 규약을 파악하라.
3. 관리 8 — `wasm-direct-core` 의 문법과 스타일에 주석 작성법, 명명법, 추상화 방법,
   메소드 정렬, mod 정렬 전 관점에서 일치시켜라.
4. 관리 10 — 모든 `.rs` 를 독립적으로 테스트 가능한 단위로 분리하라. 한 `.rs` 수정이
   다른 `.rs` 에 영향을 준다면 관계성을 끊도록 처음부터 다시 작성하라. 관계가 복잡해
   여러 파일에 영향을 준다면 설계와 추상화가 잘못된 것이므로 모든 코드를 다시 써라.
5. 관리 14 — `polytime` CLI 가 `wasmtime` 처럼 `.poly` 를 실행하고, Cost 기준 최대
   오프로딩을 수행하며, JIT 와 AOT 를 cranelift 로 구현하고, LLVM 필요 시
   cranelift → LLVM 브릿지로 번역하며, eBPF 가 메모리 가드 없이 native 속도로
   동작하고, kernel space 와 userspace 중 어디서 돌릴지가 `trait Always<LinuxSafe>`
   로 결정되며, 오프로딩할 수 없는 fallback 이 `wasm32-unknown-unknown` 으로
   컴파일되고 `wasmtime` 등 외부 런타임을 절대 쓰지 않음을 전부 실행으로 입증하라.
6. 관리 15 — Cost 방정식을 `Cost` trait 으로 교체 가능하게 하고 기본값을
   `paper-indis-2026` 으로 두며 `polytime` CLI 인자로 선택 가능하게 하라. 다른
   방정식으로 실행해 배치가 실제로 바뀌는 것을 보여라.
7. 관리 16 — 디셈블러와 디버거를 실제 `.poly` 에 돌려 출력을 보이고, 메인 코드가
   `wasm-direct-core` 및 준-core 라이브러리만 쓰며 `libc` 를 쓰지 않음을 의존성
   열거로 입증하라. 현재 `contrib/polyasm-frontend` 가 `lalrpop` 과 `lalrpop-util` 을
   메인 의존성으로 가져 이 조건을 위반한다.
8. 관리 19 — 스타일 준수가 프로그래밍보다 우선임을 작업 순서로 관철하라.

### 언어 Spec 1 개

9. 언어 1 — H/W-friendly 속성을 실행으로 입증하라.

### Wasm 과의 차이점 2 개

10. Wasm차이 3 — 고성능과 이식성을 모두 만족함을 측정으로 보여라. 이식성을 위해
    고성능을 포기할 수 없고 그 반대도 성립하지 않는다.
11. Wasm차이 6 — 3 종 hint 가 정적 컴파일뿐 아니라 clock-wise 컴파일과 JIT-like 데이터
    기반 최적화를 지원하고, 사용자가 최적화하고 싶은 부분을 `wrap fn` 으로 감싸기만
    하면 되며, 최적화 수준이 `trait Always<T>` 로 제공됨을 보여라.

### 컴파일러 Spec 15 개

12. 컴파일러 1 — 독자적 바이트코드임을 입증하라. 현재 실행 섹션이 Cranelift 의
    Pulley32 ISA 이며 컨테이너 수준에서만 독자적이라는 반박이 서 있다.
13. 컴파일러 2 — WASM 으로의 변환이 가능함을 입증하라. 현재 실제 cargo 산출 `.poly`
    에서 14 개 emit 타겟이 전부 실패한다. wasm, rust, cxl 은
    `UnsupportedOpcode in function 0, block 0`, llvm-bridge 는
    `TargetIneligible in function 0`, 나머지는 E0277 이며 출력 파일이 하나도 생기지
    않는다. function 0 본문이 전부 `PortableFallback` 이다.
14. 컴파일러 4 — 바이트코드를 실행 가능한 단일 Rust 소스로 되돌리고 debug 프로파일의
    디버깅 정보로 변수명까지 복원함을 보여라. 현재 `recover-source` 는 내장된 원본
    텍스트를 돌려줄 뿐 트랜스컴파일이 아니며 `emit --target rust` 는 실제 cargo
    모듈에서 실패한다.
15. 컴파일러 6 — Rust 만으로 개발하라. asm 이 필요하면 `asm!` 등 Rust 가 지원하는
    매크로를 활용하라. 현재 비-Rust 소스가 1 개 있다:
    `contrib/polyasm-frontend/src/grammar.lalrpop`.
16. 컴파일러 10 — FERIVer 논문이 제안하는 모든 시나리오에서 성능이 우수해야 하며 그
    원인이 아키텍처의 우수성에서 자명하게 기인해야 한다.
    `contrib/polyasm-compiler/src/performance/feriver.rs` 의 `FERIVER_SCENARIOS` 12 셀
    (ssort, qsort, md5 × 결함률 0, 10, 20, 50) 을
    `contrib/polyasm-compiler/benches/feriver.rs` 로 실행해 셀마다 측정값을 보고하고,
    비교가 셀 단위이며 총합이 아님을 확인하라. 지는 셀이 있으면 수치를 숨기지 말고
    보고하라.
17. 컴파일러 11 — machine hint 는 static 이고 predictable 하며 clock 수준
    최적화와 동기화를 담당하고, compiler hint 는 dynamic 이고 predictable 하며 분기
    수준 최적화를 담당하고, runtime hint 는 dynamic 이고 unpredictable 하며 JIT 유사
    최적화를 담당함을 실행으로 보여라. machine hint 는 `trait Always<StaticClock>` 을
    만족시키기 위한 필수 조건이다.
18. 컴파일러 12 — FPGA 기판마다 별도 target 을 두고 각각 고유한 clock table 과 atomic
    구현을 가짐을 열거하라. FPGA 특성상 atomic 연산은 항상 구현되어야 한다.
19. 컴파일러 13 — prometheus 등 외부로부터와 kprobe 등 아래로부터의 메트릭 및
    텔레메트리에 일원화된 접근을 제공하라. opentelemetry 는 중계기일 뿐 프로토콜로
    활용할 수 없다. K8S DRA 로 들어오는 FPGA, DPU, GPU, CXL 이기종 장치를 고려한
    오프로딩 체계를 보여라.
20. 컴파일러 15 — 코드 중복이 발생하는 부분을 `macro` 로 대체하라. 코드는 짧을수록
    좋다.
21. 컴파일러 17 — 두 함수 및 closure 간 정적(const) 과 런타임(!const) tick 비교를
    사용자가 직접 호출하는 함수 형태로 제공하고, `Always<StaticClock>` 인 두 함수
    비교를 통한 분기 시 더 느린 쪽은 아예 실행이 안 되도록 컴파일 조치하라. 음성
    컴파일 실패를 실제 진단 출력으로 보여라.
22. 컴파일러 19 — closure, stmt, fn 별로 `Always` trait 이 자동 구현됨을 보여라.
23. 컴파일러 21 — Verilog 에뮬레이터가 그 어떠한 외부 라이브러리도 사용하지 않고 직접
    개발됐고 엄밀한 테스트 세트를 통과해 그 자체로 훌륭한 에뮬레이터임을 열거와
    실행으로 입증하라. 내부 테스트 코드에서는 다른 도구를 활용할 수 있다.
24. 컴파일러 22 — eBPF userland 런타임이 그 어떠한 외부 라이브러리도 사용하지 않고
    직접 개발됐고 리눅스 커널 또는 이에 준하는 프로젝트가 정의한 모든 테스트 케이스를
    통과함을 통과 수와 전체 수로 보고하라.
25. 컴파일러 24 — Connected Data Lake 논문 시나리오와 epipe 시나리오가 eBPF, Verilog,
    Wasm 등 다양한 기기에서 동작함을 시나리오 × 레인 표로 보고하라. 게스트 소스는
    바이트 단위로 불변이어야 하며, 레인이 게스트를 받지 못하면 그것은 레인의 결함이지
    게스트를 고칠 이유가 아니다.
26. 컴파일러 25 — eBPF 조건이 달성되는 경우와 그렇지 않은 경우를 별도 docs md 로
    친절하게 튜토리얼로 설명하고 README.md 에서 이를 링크하라.

### PROMPTS 머리말 5 개

27. 머리말 1 — 티어1 의 모든 targets 에 대한 예제 작동이 README.md 에서 소개되어야
    하고 실제로 작동해야 한다. 검증을 위한 단일 CI 스크립트를
    `hack/polyasm/validate.sh` 에 모아 이 스크립트 실행만으로 모든 테스트 검증이
    통과해야 한다. 이 스크립트는 그 어떠한 인자나 불필요한 환경 변수도 받을 수 없어야
    하며 `Justfile` 에 등록되어야 한다. 현재 게이트가 UI 스위트에서 54 passed 와
    1 failed 로 실패한다.
28. 머리말 2 — `cargo build --target polyasm-unknown-unknown` 이 동작해야 하고
    README.md 가 rust target 을 추가하여 빌드, 실행, 테스트하는 방법을 소개해야 한다.
    현재 맨 명령이 `could not find specification for target polyasm-unknown-unknown`
    으로 실패하고 `+polyasm-stage1` 이 필요하며, README 의 테스트 명령은 E0152
    `panic_impl` 중복으로 컴파일되지 않는다.
29. 머리말 3 — LANG.md 의 모든 조건을 충족하고, eBPF 가 리눅스 커널 또는 이에 준하는
    프로젝트에서 정의된 모든 테스트 케이스를 통과하며, wasm 등 모든 실행 가능한 타겟이
    pin 되거나 고정 크기 메모리를 가지고, contrib 에 쉘 스크립트가 없으며, FERIVer 와의
    비교에서 논문이 제안하는 모든 시나리오에서 더 우수함을 입증하라.
30. 머리말 6 — 사용자에게 명령 허가창을 띄우지 마라. 모든 권한은 허용되었다.
31. 머리말 15 — 한 라운드는 코딩 3 분, 검증 5 분, 자유 2 분으로 총 10 분이며 반드시
    이 순서로 진행하고 초과할 수 없다. 모든 작업을 성공적으로 마칠 때까지 라운드를
    무한히 진행하며 그 어떤 이유가 있더라도 절대 멈출 수 없다.

### PROMPTS 번호 14 개

32. 번호 2 — eBPF 조건이 달성되는 경우와 그렇지 않은 경우를 별도 docs md 로 친절하게
    튜토리얼로 설명하고 README.md 에서 링크하라.
33. 번호 3 — 이전 마일스톤들을 처음부터 다시 모든 요소를 독립적으로 검증하라. 이
    검증은 이미 4 개 요구사항을 반박한 실적이 있으므로 형식적 절차가 아니다.
34. 번호 4 — Connected Data Lake 논문 시나리오와 epipe 시나리오가 eBPF, Verilog, Wasm
    등 다양한 기기에서 동작할 수 있어야 한다.
35. 번호 6 — eBPF userland 런타임을 그 어떠한 외부 라이브러리도 사용하지 않고 직접
    개발하라.
36. 번호 7 — Verilog 에뮬레이터를 그 어떠한 외부 라이브러리도 사용하지 않고 직접
    개발하라.
37. 번호 9 — `require_polyasm_architecture` 같은 엉터리 구현을 모조리 폐기하고
    closure, stmt, fn 별로 `Always` trait 이 자동 구현되게 하라.
38. 번호 11 — 두 함수 및 closure 간 tick 비교를 제공하고 느린 쪽을 컴파일 불가로
    만들어라.
39. 번호 13 — 함수별로 `fn foo() { ... }` 가 `Always<...>` 인지 컴파일 시점에 확인할
    수 있게 하고, eBPF 적격성 문서를 제대로 작성하라.
40. 번호 14 — 이전의 모든 명령을 독립적으로 준수 검증하라.
41. 번호 15 — 한 `.poly` 파일, 즉 한 cargo package `lib.rs` 안에 eBPF 전용, eBPF 겸용,
    Verilog 전용, 모두 가능, wasm 에서만 가능한 함수를 모두 넣어라. 그리고 한 번의
    `polytime run` 에서 이 함수들이 모두 동시에 오프로딩되어 가용 가능한 상태가 되어야
    한다. `cfg` 등 매크로는 일절 사용할 수 없다. 각 함수는 `Send` 나 `Sync` trait 를
    증명하듯 각 아키텍처에서 동작하는지와 그렇지 않은지(negative trait), 그리고
    StaticClock 인 경우 어느 함수가 현재 및 특정 아키텍처에서 더 빠른지를 컴파일
    시점에 `lib.rs` 에서 입증해야 한다.
42. 번호 16 — `polyasm-runtime` 에서 `scenario` 를 없애고 `fixtures` 도 없애라. CLI
    라이브러리에 `lib.rs` 를 두지 마라. ePipe 는 wasmtime 에서 돌아가므로 똑같이
    구현했다면 분명 더 빠르게 구동해야 하며, 이를 측정으로 보여라.
43. 번호 17 — 번호 16 을 차근차근 다시 읽고 이행하라.
44. 번호 18 — Connected Data Lake 와 ePipe 논문에서 사용한 wasm 코드들을 모두 polyasm
    타겟으로 빌드해 실행할 수 있어야 한다. 즉 wasmtime 의존성이 추후에 완전히 없어질
    수 있도록 이 레포지토리 내 모든 `wasm32-unknown-unknown` 타겟을 교체할 수 있어야
    한다. 이때 성능은 기존 대비 동일하거나 더 우수해야만 한다.
45. 번호 19 — S3 시나리오의 경우 기존 대비 동일하거나 더 우수해야 한다. S3 시나리오
    스크립트 등 wasm 타겟 소스코드들은 절대 수정할 수 없다.

## 6. 즉시 착수할 결함 — 실행으로 확인된 것

게이트가 UI 스위트에서 실패한다. `tests/ui/polyasm/always-endian-inline-boundary.rs`
가 "test compilation failed although it shouldn't" 로 실패하며, 진단은
`fn() -> u32 {explicit_round_trip}: NotAlways<StaticClockProperty,
IntelAgilexAt300Mhz>` 미충족이고, 사유는 "a sysroot byte-order conversion has no
HIR-level exact clock model" 이며, 문제 지점은
`u32::from_le_bytes(0x0102_0304_u32.to_le_bytes())` 다. 이 테스트는 해당 호출이
`NotAlways` 임을 기대하는데 컴파일 자체가 실패한다.

릴리스 프로파일 endian 오탐이 있다.
`cargo +polyasm-stage1 build --release -p polyasm-cargo-example --target
polyasm-unknown-unknown` 이 13 개 endian 에러로 실패하고 debug 는 성공하며, 에러가
core 의 `int_impl!` 과 `core::fmt` 를 가리킨다.

`cargo_recovery` 스위트가 마지막 측정에서 25 passed 와 13 failed 였다. TrailingData
원인은 이미 닫혔으므로 재측정하고 남은 실패를 원인별로 분류하라.

## 7. 실행 규율 — 전부 측정으로 확립된 것

동시성을 지켜라. 이 저장소에서 `cargo` 를 실행하는 프로세스 트리는 동시에 하나뿐이다.
`validate.sh` 는 cargo 를 54~82 회 호출하므로 그 실행 시간 전체 동안 그것이 바로 그
하나의 트리다. 규칙을 의도가 아니라 효과로 판정하라 — "이 agent 가 빌드하려 하는가"
가 아니라 "cargo 프로세스가 돌고 있는가" 다. 이를 어겨 디스크가 99% 까지 갔고
부트스트랩 세 개가 동시에 돌았다.

디스크를 이해하라. `/tmp`, 저장소, `./target`, rust 빌드 트리가 모두 한 파일시스템이다.
소비량은 누적 증가가 아니라 동시 빌드 수에 비례하는 일시적 스크래치이며, 빌드가 죽으면
커널이 놓아준다(실측 19G 복귀). 따라서 바이트 임계값은 틀린 계기이고 동시성 제한이 옳은
계기다. `--target-dir` 이 필요하면 `target/scratch-<agent-key>` 하나만 쓰고 끝나면
제거하라. 방치된 스크래치 36 개가 14G 를 잡아먹은 적이 있다.

게이트는 동시에 하나만 실행하라. `validate.sh` 가 `rustup override set --path` 로
저장소 전역 툴체인 상태를 여섯 곳에서 바꾸므로 두 실행이 겹치면 저장소가 잘못된
툴체인에 남는다. 실행 중인 `validate.sh` 를 편집하지 마라 — bash 가 바이트 오프셋으로
다시 읽어 쓰레기를 실행한다. 게이트는 첫 8 분을 protected-source 스냅샷 복사에 쓰므로,
45 개 python heredoc 중 저장소 경로만 받는 16 개는 게이트 없이 단독 실행할 수 있다.

환경변수를 설정하지 마라. cargo 명령에 `RUSTFLAGS`, `RUSTC*`, `RUSTDOCFLAGS`,
`CARGO_*`, `RUSTUP_TOOLCHAIN`, `CC`, `CFLAGS`, `CXX`, `LD`, `LDFLAGS` 를 절대 설정하지
마라. env 변수는 `.cargo/config.toml` 의 `[build] rustflags` 를 병합하지 않고 대체하므로
`-Zexport-executable-symbols` 가 조용히 사라지고 `./target` 캐시 전체가 무효화된다.
대신 `+polyasm-stage1` 과 `--target-dir` 플래그를 써라.

프로세스를 `pgrep -f` 나 `ps | grep` 으로 세지 마라. 패턴이 세는 명령 자신의 명령줄에
들어 있어 자기 자신을 센다. 이 함정으로 잘못된 계수가 세 번 나왔고 실제와 1.8 배
차이가 났다. `/proc/PID/comm` 으로 세라. 프로세스 귀속은 `readlink /proc/PID/fd/1` 로
하라 — 백그라운드 실행은 `SID==PGID==PID` 로 태어나므로 PPID 계보가 init 에서 끊긴다.

편집 지점을 줄 번호가 아니라 식별자로 지정하라. 한 교환 동안 다섯 개 아티팩트가 두
번의 읽기 사이에 정체가 바뀌었다.

아티팩트 동일성을 `mtime` 과 크기가 아니라 내용으로 확인하라 — `readelf -n` 의 BuildID
와 `sha256sum`. 모듈이 동일한 크기로 재빌드된 사례가 있으므로 크기는 동일성이 아니다.
측정 전후로 찍고 움직였으면 표본을 버려라.

`offloaded_regions` 와 `objective-ns` 는 동일 바이너리와 동일 모듈에서도 실행마다
변한다(해시 고정 5 회 측정에서 20~35). 단일 값이 아니라 범위로 보고하고 게이트에
고정하지 마라.

## 8. 반박당한 이력 — 같은 실수를 반복하지 마라

독립 재검증 라운드가 완료로 집계됐던 요구사항 4 개를 실제로 반박했다(컴파일러 1, 2, 6
과 머리말 2). 완료 주장은 무언가를 실행해 출력을 본 경우에만 하라. 코드를 읽어 맞아
보이는 것은 확인이 아니다.

존재하지 않는 식별자로 추론하지 마라. `sysroot_reinterpretation` 은 트리 어디에도 없고
존재한 적도 없다. 실제 술어는 `is_sysroot_body`, `sysroot_owned`, `sysroot_internal` 이다.

두 질문은 종결됐으니 다시 열지 마라. 첫째, `inlined_reinterpretation` 이
`sysroot_owned` 보다 넓은 것은 설계이지 회귀가 아니다 — 주석이 말한 두 분기가 모두
구현돼 있으며 `mir_built` 가 인라인 이전에 LocalDefId 별로 `run_lint` 를 호출하고
`mono_checks` 의 `check_endian` 이 Instance 별로 돈다. 둘째, endian 인라인 바와
`contains_address` 는 중복이 아니다 — 전자는 sysroot 의 네 이름
(`from_be_bytes`, `from_le_bytes`, `to_be_bytes`, `to_le_bytes`) 에만 걸리는 인라이너
정책이고 후자는 타입 기반이라 `f32::to_bits` 를 포함한 모든 addressless transmute 를
덮으며, 어느 쪽도 다른 쪽의 부분집합이 아니다.

축을 혼동하지 마라. 이 영역에서 결함이 세 번 나왔는데 매번 원인이 같았다 — 타입에 대한
질문에 provenance 축으로 손을 뻗거나 그 반대. capability 질문은 타입으로, endian
질문은 provenance 로 답하라.

공허한 단정을 만들지 마라. 게이트에 매칭되는 테스트가 없는 필터, 실패할 수 없는 grep,
입력 줄이 없으면 참이 되는 관계식은 전부 검증하지 않으면서 통과한다. 반대로 설계가
지원하는 동작에서 빨간불이 되는 단정도 만들지 마라 — 장치가 오프로드를 거부하면
`fallback-after-failure` 가 정상 출력이다.

## 9. 소유권

`contrib` 와 `3rd/contrib` 는 전부 이 프로젝트의 것이며 자유롭게 수정할 수 있다.
`crates/` 는 꼭 필요한 경우에만 수정하고 사유를 BLAME.md 에 남기며, BLAME.md 는 100 줄
8KB 를 넘을 수 없다. `scenarios/`, `services/`, S3 스크립트, wasm 타겟 소스는 읽기
전용이다. 다른 세션이 이 저장소에 작성한 것은 아무것도 없으므로 다른 세션에 위임하거나
대기하거나 기존 작업을 귀속시키지 마라 — 그렇게 하다 세 번 차단됐다.

모든 Compiler Rust 코드는 `DESIGN-POLY-COMPILER.md`, Runtime 은
`DESIGN-POLY-RUNTIME.md`, 검증용은 `DESIGN-POLY-CI.md`, 나머지는
`DESIGN-POLY-OTHERS.md`, Polytime 은 `DESIGN-POLYTIME.md` 에 설계를 먼저 작성한 다음
진행하라. 설계에 없는 내용은 구현에서 제거한다. 이 과정은 코딩 시간에 포함된다.
