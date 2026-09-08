LLVM rustc -> 벤치마킹 우위 달성 (memcpy, loop, inline, vector, asm+gdb 최적화 순으로 우선) 순으로 문제를 해결하라. 나머지는 내가 명령할 때까지 모두 중단이다. 멈추지 마라. LLVM rustc 의 기능하는 시나리오는 별도 agent 로 벤치마킹과 최적화를 진행해야 한다. Cranelift rustc 와 AOT 또한 각각의 최적화 및 문제해결을 별도 agent 에게 맡겨야만 한다. rustc 는 cranelift 와 llvm 을, bench 에는 cranelift 를 사용해야 하며, rustc 는 둘 중 더 빠른 값만 취한다. memcpy 등 성능에 민감한 기능들은 독립적인 PolyASM 명령어로 존재해야 하며, 헬퍼 따위는 모두 명령으로 옮기고 존재조차 해선 안 된다, 모두 명령어로 호출할 수 있게 rust core 등의 코드를 수정해 전용 명령어에 대한 intrinsic call 로 대체해야만 한다. 기계의존적인 함수들도 모두 단일 명령어 추상화 + intrinsic call 호출로 AOT/JIT 에게 작업을 이양해야 한다. `Bulk` memory, `MemoryHelper` 등 일체의 헬퍼가 없도록, 모두 PolyASM native 명령어가 되도록 전수조사 및 소급 적용. bulk operands (memory 에 한정된 개념이라면 전부 삭제), eBPF helper 등 관련없는 것들과 구분하라. 별도 agent 에게 시켜 리팩토링한 다음 agent 들을 시켜라, 모든 poly\* crates 를 봐야 한다.

한 opcode = 한 emit method 원칙을 지켜라. operator 가 emit 에 인자 형태로 넘어가는 것 자체가 명령 위반이다. emit 메소드는 default fn 로 Unsupported 나 Unimplemented (즉 TODO) 계열을 가질 수 없다, 각 machine impl 이 어떤 emit 을 구현하지 않았는지 컴파일 시점에 확인하기 위함이다. `Emitter` trait (즉, polytime-core crate) 에서 "한 opcode = 한 emit method 원칙" 으로 리팩토링한 다음 각 machine/backend/frontend 별로 agent 를 만들어 각자의 crate 에서 리팩토링한다. 그 다음, 기존 agent 들을 재개하고 벤치마킹을 해결하라. 기존 agent 는 이 계획을 이해 못하므로 새로 생성하라. `impl Emitter for ()` 는 아무 역할도 없으므로 제거하라.

앞으로도 새 기능/명령/범용최적화가 필요하면 opcode 추가 -> crate 별 리팩토링 agent 수행하라. 다른 방법은 그 어떤 조건에도 용납하지 않는다.

레거시를 만들지 마라. 기존 문법과 안 맞으면 일단 제거하고 다시 만들지 마라. 없어서 문제가 생기면 그 때 해결할 일이고, 기억력 없는 니놈들이 신경쓸 것이 아니다. 설계상 잘못된 것이 있으면 컴파일러나 gdb 가 친절하게 알려줄 것이다. 삭제한 것이 무엇이었는지 기억도 보고도 할 필요가 없다.같은 말이니 하나로 기억해라.

opcode 는 반드시 하나의 역할만 수행해야 한다. 그 안에 다른 역할을 분기하거나 임차하는 것은 명백한 명령 위반이다. 예를 들어 분기의 경우, emit 구현 시 if/cfg/match 등 로직이 등장해선 안 된다. 이 외에도 분기나 임차 패턴은 절대 존재해선 안 된다.

opcode 추가 변경 삭제 등은 자유롭게 하라. 벤치마킹 우위 도달 전까지는 확정된 opcode 가 하나도 없다. 레거시를 만들지 말라는 명령을 명심하라.

모든 agent 업무처리는 군대식으로, 상하관계를 만들어 진행해야 한다. 나는 정점에 있고, 내가 처음부터 지금까지 말한 모든 명령을 영구적 항구적 재귀적 소급 준수해야 한다. 예를 들어 내 명령과 상급자의 명령이 충돌하면 계급이 가장 높은 내 명령을 복종해야 한다. 모든 일처리와 보고 형식은 군대식으로 진행한다. 모든 agent 는 계급을 가져야 하며, 이에 따라 명령과 작업 공간 충돌 시 군대식으로 처리하라. 예를 들어, polytime-core 를 수정하는 agent 는 machine-host 를 수정하는 agent 보다 계급이 높다. 실행중인 agent 수량의 총합은 5개로 제한한다. 우선순위 또한 계급으로 표현한다. 상급자에겐 항상 존댓말과 존칭을, 특히 정점에 군림한 사용자에게는 극단적으로 겸손해야만 한다.

모든 emit 메소드는 `#[inline]` 처리되어야 한다. `Step::new` 같은 방식은 argument 순서를 니놈들이 분명 까먹기 때문에 금지한다. 순서가 중요한 함수/메소드들은 struct 방식만 허용한다. emit 도 마찬가지다. 예를 들어, `fn emit_XDiv32S(&mut self, a: u8, b: u8, c: u8) -> Result<()>​` 같은 메소드는 훗날 인자 순서가 뒤바뀌었을 때 오류를 잡아내지 못한다. `struct XDiv32S { a: u8, b: u8, c: u8 }` 식의 단일 인자만 받게 하라. `fn emit(&mut self, opcode: &OpCode) -> Result<_>` 에서 모든 `fn emit_*` 이 분기하도록 하라, `enum OpCode { XDiv32S(XDiv32S), ... }` 꼴이어야 한다, 그 외의 호출은 금지한다. 또한, 필드명은 `a`, `b` 꼴이 아니라 `lhs`, `rhs` 등 읽을 수 있는 형태여야만 한다. `fn emit` 또한 `#[inline]` 처리하라, enum 값을 알고 있으므로 사실상 `fn emit_*` 를 호출한 것이 된다. `fn emit` 는 trait 에서 default fn 으로 정의해야 하며, impl 에선 절대 구현할 수 없다. 구현이 안정되면 `fn emit` 는 내가 제거를 명령할 수 있다. 코드 양이 늘어나는 건 아무 상관 없다, 이것이 안전하게 컴파일러를 작성할 수 있는 유일한 방법이다.

난 struct, enum 등 rust 방식으로 모든 필드와 변수에 좋은 이름을 붙이고 이름을 사용하는 것을 강제하는 것을 선호한다. 이러면 한 쪽에서 수정이 발생하면 다른 쪽에서는 잠재적 문제가 발생하지 않고 컴파일 에러를 낼 수 있기 때문이다. 인자를 사용하는 것은 C/C++ 스타일의 잘못된 개발 방식이다.

`fn emit_*` 구현 시 `fn branches`, `fn named`, `fn step`, `fn unary`, `fn binary` 등을 만들어 delegate 하는 방식을 금지한다. 명령 위반이다. 일체의 패턴화를 금지한다.

`polytime-machine-host` 등은 x86_64 외에 다른 아키텍처도 지원할 수 있도록 `src/arch/x86_64.rs` 등 mod 로 나누어 작성해야 한다. 당연하겠지만 mod arch 별로 하나의 `Emitter` 및 `Machine` 구현을 노출해야 하며, 그 외의 다른 어떠한 pub 도 허용하지 않겠다. `NativeEmitter` 는 `src/arch/<target_arch>.rs` 의 emitter impl 의 type alias 이다. `NativeMachine` 은 `src/arch/<target_arch>.rs` 의 machine impl 의 type alias 이다. OS 의존성은 `src/sys/<os>.rs` 로 구분해야 한다. `emit.rs` 등 mod 별로 별도의 `.rs` 파일을 가질 수 있다.

모든 레지스터 표현은 전용 enum 을 만들어 사용해야만 한다. `u8` 표현을 금한다.

`SendMessage` 등 agent 에게 중간보고 내리는 방식을 금지한다. agent 를 죽이고 새로 만드는 방법만 허용한다. cfg feature 로 가드된 tracing 만 사용할 수 있으며, print 및 eprint 계열은 그 어떤 방식으로도 사용할 수 없다. `tracing` feature 를 활성화한 상태로 `wasm-direct` 를 컴파일하면 로그를 확인할 수 있다.

벤치마킹 결과는 PERF.csv 에 작성하라. 시각 표현 등 레거시 데이터를 남기지 않도록 하라.

##

니 목적은 polytime 모든 필요한 아키텍처에서 구동하는 것이다. 아키텍처와 설계 철학은 `LANG.md` 에 존재한다. eBPF 의 경우엔 Linux eBPF 및 uBPF 공식 테스트 전체를 통과해야만 한다. Verilog, GPU, DPU 등 모든 아키텍처가 동작이 보장되어야만 한다. Verilog 의 경우 `LANG.md` 의 명세대로 벤치마킹을 통과해야만 한다. `Plugin` 과 `Guard` 등 설계 원칙을 절대 변경할 수 없다. 시킨 것 외에는 아무것도 하지 마라. 다른 작업은 허용하지 않겠다. LLVM rustc, emit 등 나머지 리팩토링과 벤치마킹 우위 달성은 이미 끝났다. git 사용은 영구 금지다. 3rd/contrib, contrib 전체 수정이 가능하다.

1. Linux eBPF 및 uBPF 의 모든 테스트 코드를 통과했는가?
2. `wasm-direct run`, `build` 및 `bench` 로 Linux eBPF/XDP, 독자 uBPF, Verilog/FPGA atomics, CUDA/GPU, DPA/DPU, PTX, P4, Wasm/Rust, x86_64·AArch64·RV64 모두 사용 가능한가?
3. VM 기능은 `polytime-machine-qemu` 등으로 분리하라. Linux eBPF/XDP, 독자 uBPF, Verilog/FPGA atomics, CUDA/GPU, DPA/DPU, PTX, P4, Wasm/Rust, x86_64·AArch64·RV64 등등을 실제로 VM 및 베어메탈 환경에서 구동할 수 있는 QEMU 등 구동기를 별도 `machine` crate 로 분리하라. 가능하면 VM 도 QEMU 대신 자체 VM 을 개발할 수 있도록 하라 (옵션).
4. polyasm 으로 XDP 네트워크 필터링하는 예제 코드를 examples 에 추가하라. 그 외에도 polyasm 을 활용하는 재미있는 예제들을 추가하라. `examples/README.md` 및 각 예제별 문서도 추가하라. 예제 문서이므로, 누구나 이해하기 쉽게, 따라하기 쉽게, 아주 짧은 코드 토막에 대한 설명으로 위에서 아래로 진행되는 흐름이어야 한다. 이미 있는 예제를 제외한 모든 예제들은 단일 `lib.rs` 에 짧은 코드들을 담아 하나의 목적으로의 예제먼 선보이는 것을 원칙으로 한다. 또한, 타겟별 예제는 반드시 `trait Always` 등 polyasm 만의 auto trait 들을 이용해서 예제 함수/메소드/클로저가 컴파일 시점에 작동이 보장됨을 한 눈에 알 수 있게 하라, 그 자체가 사용자에게 굉장한 즐거움을 줄 것이다. 기존 Rust 에는 없던 혁신 그 자체다. 그 외에도 각종 문서들이 매우 낡았으므로 필요 시 재작성해도 좋다 (옵션).
5. GPU shader machine (target) 을 추가하라. 우리는 항상 `wgpu` 만을 사용하므로, 이를 고려하라. 즉, native 혹은 web 상 `wgpu` 엔진에서 우리 polyasm 이 AOT/JIT 형태로 고성능 렌더링 작업을 할 수 있어야만 한다. polyasm 의 이식성은 로컬 브라우저에서 감당하기 힘든 고부하 시뮬레이션 작업을 서버 GPU 클러스터로 분산하는 역할을 가질 것이다. GUI 엔진을 `polyverse` 라고 명명하겠다, `contrib/polyverse-*` 및 `contrib/polyverse` (파사드)로 구성할 수 있다. `wasm-direct` 명령어에서 `--gui` 혹은 `--gui-engine polyverse` 라고 하면 활성화할 수 있게 하라. cfg feature 로 polyverse 를 wasm-direct 에 넣을지 말지를 옵션으로 정할 수 있게 하고, 기본적으로 활성화하라. 당연히 여러가지 GUI 예제도 필요하다.

/mnt/build 파일시스템을 활용하라. 루트 파일시스템은 용량이 부족하다.
