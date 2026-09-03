# polytime 설계

> **설계 문서는 조정자만 수정한다.** 구현하는 쪽은 읽기만 한다. 설계와 어긋나는 것을 발견하면 문서를 고치지 말고 보고하라, 코드가 틀렸는지 설계가 틀렸는지는 판단이고, 그 판단을 한 곳에서 내려야 설계가 하나로 남는다. 문서를 고쳐 코드에 맞추는 것은 설계를 없애는 가장 빠른 방법이다.

> **줄바꿈은 문단 하나가 한 줄이다.** 하드랩은 문단 한 곳을 고칠 때마다 그 아래 전부를 다시 흐르게 해 변경보다 큰 diff 를 만들고, 접힌 위치에 의존하는 편집을 깨뜨린다. `LANG.md` 도 같다.

## 논제

**PolyASM 을 IR 로 삼으면, 서로 다른 컴파일 엔진들과 서로 다른 가속기들이 한 프로그램 안에서 동시에 일한다.**

Cranelift 와 LLVM 과 Pulley 는 잘하는 것이 다르다. LLVM 은 인라이닝 뒤 SROA/mem2reg 로 지역 상태를 레지스터에 올린다. Cranelift 는 빠르게 컴파일하며 그래프 기반 최적화로 **어느 로직이 다른 장치로 옮겨갈 수 있는지**를 읽어낸다. Pulley 는 아무것도 없는 곳에서 도는 해석기다. PolyASM 이 허리로 들어가면 셋이 조합된다. LLVM 이 최적화한 함수를 Cranelift 가 x86 으로 낸다. 같은 프로그램의 다른 함수는 커널 eBPF 로 오프로딩되고, 검증을 통과하지 못한 나머지는 해석 실행으로 떨어진다, **한 번의 인스턴스화 안에서**. 어느 함수가 어디로 갈 수 있는지는 `Always<T>` 가 **증명**한다.

성능과 이식성을 맞바꾸지 않는 것이 목표다. 가속기가 있으면 전부 쓰고, 없으면 같은 바이트코드가 그대로 돈다.

## 분류학

기존 시스템들을 여섯 축으로 놓으면 비어 있는 칸이 보인다.

- **A. 배포 산출물**, 하나의 아티팩트를 그대로 실어 나를 수 있는가.
- **B. 레지스터 모델 IR**, 기계에 가까운 배치를 표현할 수 있는가.
- **C. 엔진 교체 가능**, 허리 양쪽의 컴파일 엔진을 자유롭게 바꿀 수 있는가.
- **D. 구역별 이기종 배치**, _하나의 인스턴스화_ 안에서 함수마다 다른 장치로 갈 수 있는가.
- **E. 타입 수준 적법성 증명**, 오프로딩 가능 여부를 타입이 증명하는가.
- **F. 하드웨어 합성**, 명령어별 사이클 수준까지 내려가 RTL 이 되는가.

|                        | A     | B     | C     | D     | E     | F     |
| ---------------------- | ----- | ----- | ----- | ----- | ----- | ----- |
| LLVM IR                | ✗     | ✓     | ✗     | ✗     | ✗     | ✗     |
| MLIR                   | ✗     | ✓     | ✗     | 부분  | ✗     | 부분  |
| WebAssembly            | ✓     | ✗     | 부분  | ✗     | ✗     | ✗     |
| eBPF                   | ✓     | ✓     | ✗     | ✗     | ✗     | ✗     |
| SPIR-V                 | ✓     | 부분  | ✗     | ✗     | ✗     | ✗     |
| JVM / .NET IL          | ✓     | ✗     | 부분  | ✗     | ✗     | ✗     |
| OpenMP·OpenACC·SYCL    | ✗     | ✓     | ✗     | ✓     | ✗     | ✗     |
| XLA·TVM                | ✗     | ✗     | ✗     | ✓     | ✗     | 부분  |
| HLS (Vitis 등)         | ✗     | ✓     | ✗     | ✗     | ✗     | ✓     |
| **PolyASM / polytime** | **✓** | **✓** | **✓** | **✓** | **✓** | **✓** |

각 칸이 왜 그런지가 중요하다.

**LLVM IR** 은 `datalayout` 과 타겟 삼중항을 IR 에 박아 한 타겟에 고정된다(A✗), 컴파일 엔진은 툴체인이 고정한다(C✗). "이 함수가 eBPF 검증기를 통과하는가" 는 백엔드 진단으로만 나타난다(E✗).

**MLIR** 은 여러 층위를 담지만 **컴파일러 내부 프레임워크**다. 안정된 아티팩트도 런타임 ABI 도 없어 실어 나를 것이 아니며(A✗), dialect 변환은 한 툴체인 안의 컴파일 시점 사건이라 엔진 교체가 아니다(C✗).

**WebAssembly** 는 이식성을 완성하고 스택 기계 어휘에 머물러 배치를 런타임에 위임한다(B✗). 명령어 집합은 닫혀 있어 클록·원자성 강도·보드별 사이클을 명세 개정으로만 받는다(F✗). Wasm 의 출력 대상은 wasm 실행 엔진 하나다.

**eBPF** 는 검증기의 모양 그 자체다. 그 제약이 곧 스펙이라 일반 프로그램의 허리가 되지 못한다(C✗, D✗).

**OpenMP·OpenACC·SYCL 이 가장 가깝다.** 한 프로그램이 GPU 로 오프로딩한다(D✓). 대상은 사실상 GPU 로 고정된다. 적법성은 `#pragma` 로 개발자가 **주장**한다(E✗). 배포 단위는 소스이거나 한 툴체인에 묶인 fat binary 다(A✗). 커널 검증 대상과 합성 대상은 각자의 툴체인에 남는다.

**빈 칸은 여섯 축을 동시에 만족하는 자리다.** 일반 목적 프로그램을 담는 바이트코드이고 컴파일러 IR 이고 배포 아티팩트다. 오프로딩 적법성을 타입으로 증명하며 한 번의 인스턴스화 안에서 **검증기가 지키는 커널 공간·합성된 하드웨어·샌드박스·네이티브** 처럼 실행 모델이 근본적으로 다른 장치들에 함수 단위로 흩어진다. PolyASM 은 셋의 **합집합**을 노리므로 이 자리에 선다.

### 적대적 검토

설계는 아래 반론들에 반증 가능한 답을 갖는다.

**"MLIR 을 다시 만든 것인가."** MLIR 은 컴파일러 내부 표현으로 산다. 여기서는 `.poly` 하나가 배포 단위이자 컴파일 단위이고 `polytime` CLI 가 `wasmtime` 처럼 `.poly` 를 직접 실행한다. **반증 시험**: MLIR 모듈을 다른 벤더의 런타임에 그대로 던져 실행시켜라. 결과는 거부다.

**"wasm 에 절차를 더한 것인가."** wasm 은 스택 기계 어휘로 `.so` 배치를 런타임에 위임하고, 닫힌 명령어 집합으로 FPGA 사이클을 명세 개정에 맡긴다. **반증 시험**: 같은 wasm 모듈의 한 함수를 커널 eBPF 로, 다른 함수를 Verilog 로 내고 둘이 서로를 부르게 하라. 결과는 거부다.

**"OpenMP 오프로딩과 같지 않은가."** 대상이 열려 있고, 적법성을 타입이 증명하며, 오프로딩 실패가 그 함수를 집에 남긴다. **반증 시험**: `#pragma omp target` 이 붙은 함수가 float 을 쓴다는 이유로 eBPF 를 거절당했을 때, 그 프로그램이 그대로 컴파일되고 그 함수만 호스트에 남는가. 그렇지 않다.

**"해석 실행 fallback 이 있으니 결국 느린 것인가."** fallback 은 프로그램 **함수 단위**로 걸린다. 해석 실행에 남는 함수는 아무 가속기도 받지 않은 함수뿐이고, 나머지는 각자 최적의 장치에 있다.

**"비용 모델이 틀리면 오프로딩이 손해다."** 그래서 배치 서명이 호출하는 쪽의 machine 을 함께 받는다. 경계를 세지 않고 결정하는 배치는 **작성할 수 없다**. 그리고 기준선인 `()` 배치는 아무것도 옮기지 않으므로, 배치는 "옮기지 않기"를 이겨야만 채택된다.

**"엔진 교체는 말뿐이고 IR 이 한 엔진의 가정을 흘릴 것이다."** 반증 시험이 설계에 내장되어 있다: PolyASM frontend → PolyASM machine 의 항등 경로가 `encoded()` 통과 복사로 성립해야 한다. 성립하지 않으면 trait 이 잘못된 정보를 나르는 것이고 그 사실이 즉시 드러난다. 또한 이미 서로 독립인 두 frontend (cg_clif 와 LLVM)가 같은 IR 을 만든다.

## 이름 규약, trait 이름은 표준 명사다

Trait 은 일반화를 뜻하므로 **이름도 일반적이다.** 컴파일러 문헌이 이미 쓰는 명사를 그대로 쓰며, 그 명사가 곧 그 trait 이 무엇인지에 대한 주장이다.

| 개념               | 이름                    | 출처                      |
| ------------------ | ----------------------- | ------------------------- |
| 컴파일 대상 전체   | `Program`               | 컴파일러 문헌의 표준 명사 |
| 명령어 하나        | `Instruction`           | 동일                      |
| 소스 → IR          | `Frontend`              | 동일                      |
| IR → 실행 방식     | `Backend`               | 동일                      |
| IR → 기계 코드     | `Machine`               | LLVM `TargetMachine`      |
| IR 검증·가공       | `Plugin`, `ChainPlugin` | 널리 쓰이는 확장 지점     |
| 함수 → 장치 배치   | `Placement`             | 배치·라우팅의 표준어      |
| 함수의 증명된 성질 | `Attributes`            | LLVM·ELF 의 표준어        |

### 아무것도 하지 않는 구현은 `()` 이다

**단위 타입이 이미 그 뜻이다.** `NoopPlugin` 이나 `EmptyProgram` 은 같은 말을 이름 하나 더 써서 하는 것이다.

```rust
impl Program for ()
impl<P: Program + ?Sized> Plugin<P> for ()
impl<P: Program + ?Sized> Placement<P> for ()
impl Frontend for ()
impl<P: Program + ?Sized> Machine<P> for ()
```

이름을 하나도 발명하지 않고 얻는 것이 그 이상이다. **`()` 는 `ChainPlugin` 의 항등원이다.** `ChainPlugin<(), T>` 와 `ChainPlugin<T, ()>` 가 `T` 와 같게 동작하므로 plugin 조합은 결합법칙과 항등원을 갖는 모노이드가 되고, 체인을 조립하는 코드가 빈 경우를 특별 취급할 필요가 없다. 배치에서도 같다: `()` 는 모든 함수를 `DEFAULT_MACHINE` 에 두는 배치이며, "아무것도 옮기지 않기"라는 측정 기준선이다.

## 엔진과 단계는 다른 축이다

**Cranelift / LLVM / Pulley 는 엔진**이며, 같은 엔진이 허리의 양쪽 어디에나 선다.

| 엔진      | 허리 왼쪽 (source → PolyASM)          | 허리 오른쪽 (PolyASM → target) |
| --------- | ------------------------------------- | ------------------------------ |
| Cranelift | `cg_clif` 로 Rust → PolyASM           | x86 방출, JIT                  |
| LLVM      | Rust/C/C++ → PolyASM (최적화 통과 후) | `cranelift → LLVM` 브릿지      |
| Pulley    | ,                                     | 해석 실행                      |

엔진마다 잘하는 것이 다르다. LLVM 은 인라이닝 뒤 지역 상태를 레지스터에 올리고, Cranelift 는 그래프 최적화로 오프로딩 가능성을 읽으며, Pulley 는 아무것도 없는 곳에서 돈다. **허리가 셋을 한 프로그램 안에서 함께 쓰게 한다.**

## 불변 원칙 넷

1. **모든 조합이 가능하다.** 축이 셋이다: **frontend × backend(AOT/JIT/Interpret) × machine**.
2. **방향은 언제나 source → `Program` → target 이다.**
3. **`.poly` 의 클로저/함수 등 구역마다 target 이 다를 수 있다.** (`LANG.md` 14·23·44·52)
4. **IR 은 반드시 trait 로 추상화된다.**

## 타입 규약

**object-safety 는 실제로 `dyn` 으로 저장하는 trait 에만 요구된다.** 서명이 전부 제네릭이므로 그 밖의 trait 에서 object-safety 는 값을 하지 못한다. `Machine` 은 이기종 집합에 담기므로 지켜야 하고, `Backend` 는 어디에도 `dyn` 으로 저장되지 않으므로 메소드 제네릭을 써도 된다.

Object-safety 를 깨는 것은 정확히 셋이고, **연관 타입은 셋 바깥에 있다.**

| 기능                         | 판정               | 이유                                                                   |
| ---------------------------- | ------------------ | ---------------------------------------------------------------------- |
| 연관 타입                    | **쓴다**           | `dyn Machine<Emit = X>` 로 지정하면 object-safe 가 유지된다            |
| trait 의 타입·const 매개변수 | **쓴다**           | 단형화와 object-safety 를 동시에 준다                                  |
| 메소드의 타입 매개변수       | **필요하면 쓴다**  | `dyn` 으로 저장하지 않는 trait 에서는 object-safety 가 사 줄 것이 없다 |
| 연관 상수                    | 기계의 성질에 쓴다 | 구현체가 답할 값이다                                                   |

**서명은 `impl Trait` 이나 제네릭으로 받는다.** 메소드도 함수도 타입도 그렇다. 모든 주요 trait 이 object-safe 하다는 것은 `dyn` 이 *가능하다*는 뜻이다. 서명에 `dyn` 을 쓰면 그 경계마다 vtable 을 지나고 단형화가 끊긴다. 반드시 필요한 경우, 즉 서로 다른 구현을 한 컬렉션에 담아야 하는 자리에만 허용한다.

저장을 위해 모든 trait 에 `&mut T` 와 `Box<T>` 포괄 구현을 둔다. `dyn` 은 그렇게 **저장의 수단으로 남는다.**

## trait 의 전체 정의

설계의 전부다. 여기 적힌 그대로 구현한다.

### `Program`

```rust
pub trait Program {
    fn entry(&self) -> Option<u32>;
    fn functions(&self) -> u32;
    fn function(&self, ordinal: u32) -> Option<Function>;
    fn name(&self, ordinal: u32) -> &str;
    fn attributes(&self, ordinal: u32) -> Attributes;

    fn instructions(&self, function: u32) -> u32;
    fn instruction(&self, function: u32, index: u32) -> Option<Instruction>;
    fn table(&self, record: u32, index: u32, arms: &mut [Option<u32>]) -> usize;
    fn mask(&self, function: u32, index: u32) -> u128;
    fn constants(&self) -> &[u8];
    fn encoded(&self) -> Option<&[u8]>;

    fn replace(&mut self, function: u32, index: u32, with: Instruction) -> Result<()>;
    fn stage(&mut self, function: u32, index: u32, with: Instruction) -> Result<()>;
    fn commit(&mut self) -> Result<()>;
}

impl Program for () { ... }
impl<T: Program + ?Sized> Program for &mut T { ... }
impl<T: Program + ?Sized> Program for Box<T> { ... }
```

`Instruction` 은 `Copy` 이며 opcode·레지스터·즉치와, 분기 표와 셔플 마스크를 가리키는 색인만 담는다. 길이가 프로그램의 것인 피연산자는 `table` 과 `mask` 로 따로 읽으므로 값이 작게 유지된다.

`Attributes` 는 `contrib/polyasm/src/property.rs` 의 `Property` 들에 대응하는 비트 집합이다. `STATIC_MEMORY`, `STATIC_MEMORY_UPPER`, `LINUX_SAFE`, `EBPF`, `STATIC_CLOCK`. 증명하지 못한 frontend 는 빈 집합을 답하고, **모르는 것과 안 되는 것이 같은 답을 가지므로** 증명 없는 frontend 도 정상 동작한다.

### `Frontend`

```rust
pub trait Frontend {
    type Output: Program;
    type Preferred: Machine<Self::Output>;

    fn language(&self) -> &str;
    fn translate(&self, source: &[u8]) -> Result<Self::Output>;
}
```

`type Output: Program` 이 원칙 4 를 타입 경계로 만든다. 어기는 frontend 는 컴파일이 거부한다. `Preferred` 는 아무것도 고르지 않았을 때 쓰이는 기본 machine 이다. `Pipeline` 이 다른 machine 을 고르면 그쪽이 이기므로 원칙 1 의 자유 조합이 그대로 남는다. 연관 타입은 기본값에 이름을 주는 데 쓴다.

### `Plugin`

```rust
pub trait Plugin<P: Program + ?Sized> {
    fn name(&self) -> &str;
    fn transform(&self, program: &mut P, capabilities: &Capabilities) -> Result<()>;
}

pub struct ChainPlugin<T1, T2>(T1, T2);

impl<P: Program + ?Sized> Plugin<P> for () { ... }
impl<P: Program + ?Sized, T1: Plugin<P>, T2: Plugin<P>> Plugin<P>
    for ChainPlugin<T1, T2> { ... }
```

`()` 가 항등원이고 결합법칙이 성립하므로 plugin 조합은 모노이드다. 비가환이며, T1 이 먼저 돌고 T2 가 그 결과를 받는다. 거부는 체인을 끊는다.

### `Placement`

```rust
pub trait Placement<P: Program + ?Sized> {
    fn name(&self) -> &str;
    fn machine_for(&self, program: &P, record: u32, demands: &Demands,
                   offers: &[Capabilities], from: usize) -> Placed;
}

impl<P: Program + ?Sized> Placement<P> for () { ... }
```

`from` 이 호출하는 쪽의 machine 이므로 경계를 빠뜨린 비용 계산은 작성할 수 없다. `()` 는 언제나 `DEFAULT_MACHINE` 을 답하는 배치이며 측정 기준선이다.

### `Machine`

```rust
pub trait Machine<P: Program + ?Sized> {
    const REGISTERS: usize;
    type Emit: Copy;

    fn capabilities(&self) -> Capabilities;
    fn select(&self, instruction: Instruction, into: &mut [Self::Emit]) -> Result<usize>;
    fn region(&self, program: &P, function: u32, into: &mut [Self::Emit]) -> Result<usize>;
    fn finish(&self, emits: &[Self::Emit], into: &mut [u8]) -> Result<usize>;
}

impl<P: Program + ?Sized> Machine<P> for () { const REGISTERS: usize = 0; type Emit = (); }
```

**레지스터 수는 기계의 성질이다.** `const` 제네릭 매개변수로 두면 호출자가 틀린 수를 넣을 수 있고 검사하는 곳이 없다. 연관 상수로 두면 기계가 스스로 답하고 틀릴 자리가 없다. 레지스터 수는 반드시 spec 에서 온다. `polyasm_format` 의 `REGISTER_SET_WIDTH` 이거나, 그 기계가 실제로 가진 수(eBPF 는 11)이며, 어느 경우에도 spec 이 그 값의 출처다.

연관 상수는 object-safety 를 깬다. Object-safety 를 잃어도 되는 이유는 **서명에서 `dyn` 을 이미 금지했기 때문이다.** 두 규칙은 함께 성립한다.

### `Environment` , 기계의 상태 절반

`Machine` 은 방출을 소유하고, 실행에 필요한 상태는 `Environment` 가 답한다. 게스트의 선형 메모리, 레지스터 파일, 진입, 호출이 거기 산다. 해석기는 `Environment` 만 필요로 하며 그 서명 어디에도 `emit_*` 가 없다. 그래서 "인터프리터는 읽고 실행할 뿐이다" 가 타입 경계로 선다. 모든 `Machine` 이 `Environment` 를 만족하므로 방출하는 기계는 둘을 함께 들고, `()` 는 둘 다 자명하게 만족한다.

### 기계 집합은 튜플이다

Backend 가 여러 machine 을 몬다는 원칙 3 을 `&mut [&mut dyn Machine]` 로 적으면 `dyn` 금지와 연관 상수 둘 다에 걸린다. 그래서 집합을 타입으로 적는다.

```rust
pub trait Machines<P: Program + ?Sized> {
    const COUNT: u16;
    fn capabilities(&self, index: u16) -> Capabilities;
    fn region(&self, index: u16, program: &P, function: u32, into: &mut [u8])
        -> Result<usize>;
}

impl<P: Program + ?Sized, M0: Machine<P>> Machines<P> for (M0,) { ... }
impl<P: Program + ?Sized, M0: Machine<P>, M1: Machine<P>> Machines<P> for (M0, M1) { ... }
```

`Emit` 이 기계마다 다르므로 집합의 메소드는 바이트에서 만난다. 각 기계가 자기 `select`/`region` 으로 자기 `Emit` 을 만들고 `finish` 로 바이트를 낸다. 이렇게 하면 이기종 집합이 전부 단형화되고, `Backend::Machines` 가 그 튜플 타입이며, 어떤 machine 조합인지가 `Pipeline` 의 타입에 적힌다.

`region` 의 기본 구현은 `select` 를 차례로 부른다. 순차 기계는 기본 구현을 그대로 쓰고 GPU/DPU 는 직접 구현한다, **순차성은 기본 구현의 성질이다.** `finish` 가 바이트 방출이며, machine 이 모든 frontend 의 emit 역할을 가져간다는 사실의 서명이다.

### `Backend`

```rust
pub trait Backend<P: Program + ?Sized> {
    type Machines: Machines<P>;
    type Placement: Placement<P>;
    type Artifact;

    fn compile(&self, program: &P, machines: &Self::Machines,
               placement: &Self::Placement) -> Result<Self::Artifact>;
}
```

`Machines` 가 튜플인 것이 원칙 3 이다. backend 는 프로그램을 걸으며 함수마다 `placement` 에 묻고 해당 machine 에 넘긴다. `Artifact` 덕분에 AOT 는 ELF 를, JIT 는 진입점을, Interpret 는 `()` 를 답하면서 같은 trait 아래 선다. Interpret 구현의 `Machine` 은 `()` 이며, **인터프리터가 `Environment` 만으로 산다는 사실이 타입이다.**

### `Pipeline`, 컴파일 하나가 타입 하나다

```rust
pub trait Pipeline {
    type Frontend: Frontend;
    type Plugin: Plugin<<Self::Frontend as Frontend>::Output>;
    type Backend: Backend<<Self::Frontend as Frontend>::Output>;

    fn compile(&self, source: &[u8]) -> Result<
        <Self::Backend as Backend<<Self::Frontend as Frontend>::Output>>::Artifact>;
}
```

`.rs` → `.poly`, `.poly` → `.so`, `.rs` → JIT 은 서로 다른 세 개의 `Pipeline` 구현이다. 각각 끝까지 단형화되어 경계마다 간접 분기가 하나도 없고, 조합이 맞지 않으면 **컴파일이 실패한다.** 원칙 1 이 타입 수준에서 확인된다.

## 파이프라인

```
source ── Frontend ──▶ Program ── Plugin ──▶ Placement ── Backend ──▶ Machine* ──▶ emit
 .rs                   (trait)   순서 민감   함수→machine  AOT/JIT/Interpret
 .poly                                                    (Interpret 의 Machine 은 `()`)
 .c/.cpp
```

## 각 정의가 무엇을 강제하는가

**`Instruction` 을 값으로 건네는 것**이 엔진 조합의 전제다. 빌린 것으로 주면 모든 엔진이 하나의 메모리 배치에 묶여 trait 옷 입은 struct 가 된다. 값이면 비트팩을 든 구현체는 읽을 때 풀고 디코드된 배열을 든 구현체는 복사한다. 설계가 이름한 적 없는 표현 위에 구현 가능하다는 성질이 여기서 나온다.

**`encoded()`** 는 항등 경로다. `Some` 이면 바이트째로 `.poly` 이고 걷지 않고 통과 복사한다. `.poly` → `.so` 와 `.rs` → `.poly` 가 둘 다 필요하므로 PolyASM machine 은 한 파이프라인의 출구에, PolyASM frontend 는 다른 파이프라인의 입구에 동시에 선다. 항등 경로가 통과 복사로 성립하므로 이 trait 이 나르는 정보가 옳다.

**`stage` 와 `commit` 이 따로인 것**은 fuel 과 cost 가 존재하기 위해서다. 치환만 있으면 새 명령어를 더할 길이 없고 `Nop` 을 덮어써도 마찬가지다. 삽입을 지연시키므로 진행 중인 순회의 색인과 모든 분기 목표가 살아남고, 수선은 `commit` 에서 구현체가 한 번에 한다. 목표 철자법은 구현체만 알기 때문이다. 고정 아레나 구현체는 `stage` 에서 거부하므로 재작성은 전부 적용되거나 전혀 적용되지 않은 채로 남는다.

**`Program` 은 호출의 피호출자를 답한다.** `fn callee(&self, record: u32, index: u32) -> Option<u32>` 로 레코드 서수를 답한다. `target` 은 레코드 **안의** 색인이고 `commit` 이 그렇게 수선하므로 거기에 서수를 넣으면 손상된다. `immediate` 에 얹는 것도 틀렸다. `immediate` 의 의미는 이미 opcode 마다 다르고, 별도 접근자는 `commit` 의 수선과 무관하게 남는다. 접근자가 빠지면 machine 은 호출이 어디로 가는지 알 수 없고, 컴파일되면서 호출이 아무 데도 가지 않는 코드를 낸다.

**`Machine` 은 `Environment` 를 상속한다.** `trait Machine<P>: Environment` 이며 그 반대가 아니다. `Machine` 이 선택과 마무리만 하는 `&self` 인터페이스가 되면 그 서명 어디에서도 선형 메모리가 나올 수 없으므로 포괄 구현이 불가능하고, 방향이 뒤집힌다. `capabilities` 는 `Environment` 에만 선언되고 `Machine` 이 물려받는다. 양쪽에 두면 모든 호출부가 모호해진다. `registers` 는 `&mut [u64]` 를 답한다. 길이는 `Machine::REGISTERS` 가 말하는 단 하나의 진술이다.

**버퍼 크기는 machine 이 미리 답한다.** `fn upper_bound(&self, program: &P, record: u32) -> usize` 가 그 레코드가 낼 수 있는 최대 emit 수를 답하고, 호출자가 그만큼 빌려준다. `upper_bound` 가 빠지면 호출자는 크기를 추측하고, `Extent` 가 그 추측을 담는 이름이다.

**배치의 답은 열거형이다.** `Placed` 는 `Machine(index)` 와 `Interpreted` 를 갖는다. 색인 0 에 "아무것도 옮기지 않음" 이라는 특별한 뜻을 붙이는 것은 센티널이며, 해석 실행이 최종 fallback 이라는 사실은 변형으로 말해야 한다.

**레코드와 스텝이 두 이름이다.** `polyasm-format` 이 자기 형식을 `Record` 와 `Step` 으로 부르므로 두 이름이 표준 명사다. 설계가 `Function` 과 `Instruction` 을 쓴 자리는 `Record` 와 `Step` 으로 읽는다.

**`attributes` 는 요청이다.** `.poly` 의 각 클로저와 함수와 블록은 자기가 어느 `Always` 조건을 충족한다고 적을 수 있다. 그 값은 **신뢰가 0이다.** Dev 가 만든 것이고, 직렬화되고 나면 누구든 쓸 수 있는 바이트다. Ops 는 `attributes` 를 **오프로딩 요청**으로만 받아들이며, `.poly` 안의 모든 항목과 실행 로직에 대해 신뢰 0을 가정한다.

그러므로 `Placement` 는 `attributes` 를 후보를 좁히는 데만 쓰고, 그 함수가 정말로 그 조건을 충족하는지는 Ops 쪽이 IR 을 걸어 스스로 확인한다. 확인하는 자리는 plugin 이다. plugin 이 IR 을 읽고 판정하며, 판정이 요청과 어긋나면 요청이 진다. 증명은 소스에서 Dev 를 돕고, 바이트가 된 뒤에는 Ops 가 다시 세운다.

증명을 적지 않은 frontend 는 빈 집합을 답하고 그 함수는 집에 남는다. **모르는 것과 안 되는 것이 같은 답을 가지므로** 증명 없는 frontend 도 정상 동작하고, 요청이 붙고 Ops 가 확인한 만큼 가속이 열린다.

벤치마킹은 plugin 을 전부 비활성화한 채 돌고, 모든 코드는 호스트에 남는다.

**`Plugin` 의 창구가 `Capabilities` 뿐인 것**은 경계의 정의다. `Machine` 을 이름하는 plugin 은 이미 backend 다.

**`Placement` 가 `Capabilities` 슬라이스를 받는 것**이 plugin 과의 차이다. Plugin 은 하나를 보고 되는지를 답하고, 배치는 여럿을 놓고 고른다. 셋이 결정을 만든다. 가겠다는 요청(`attributes`, 신뢰 0이며 plugin 이 확인한다), 그 장치가 할 수 있는가(`Capabilities`), 옮길 값이 있는가(Cost, `LANG.md` 14 항과 `paper-indis-2026` 의 방정식, 경계 비용 포함). `machine_for` 는 언제나 답을 낸다. 정하지 못하면 `Placed::Interpreted` 를 답한다. 어떤 가속기도 받지 않는 함수는 집에 남으며, Interpret 가 최종 fallback 이므로 정책은 완전하다.

**`Machine` 의 진입점이 둘인 것**이 GPU/DPU 를 담는 방법이다. `region` 의 기본 구현은 `select` 를 차례로 부르고, 순차 기계는 기본 구현을 그대로 쓴다. GPU/DPU 는 `region` 을 직접 구현해 커널 하나를 통째로 받는다. 순차성은 기본 구현의 성질이지 trait 의 요구가 아니므로 비순차 기계가 trait 을 깨뜨릴 자리가 없다. `finish` 가 바이트 방출이며, machine 이 모든 frontend 의 emit 역할을 가져간다는 사실이 이 한 메소드에 적혀 있다. Frontend 는 소스 의미론을 PolyASM 의 연산 어휘로 옮기고 자기 SSA 를 PolyASM 레지스터에 배정하는 데서 멈춘다. 그래서 `polytime-machine-polyasm` 이 `.poly` 인코더가 사는 곳이고, `.rs` → `.wasm` 이 Rust frontend 에 wasm 지식 한 줄 없이 성립한다.

**커널 eBPF 와 uBPF 의 차이는 전부 `Capabilities` 와 `Attributes` 로 표현된다.** ground, heap, 창 크기, 프레임, 부호 있는 나눗셈은 필드다. 검증기가 존재하는 이유는 `requires: &[Role]` 가 담는다. 커널 기계는 `Role::Loops` 를 이름하고 userspace 기계는 빈 목록을 답하며, 그 하나가 둘의 차이 전부다. `Demands::met_by` 는 `requires` 가 이름한 plugin 의 증명을 `Attributes` 에서 읽고 증명이 빠진 record 를 거절하므로, 무한 루프를 가진 바디는 커널 machine 을 만나기 전에 집에 남는다.

**천장은 `Capabilities` 에 설 수 없다.** 걸음 수, 명령 수, 호출 깊이는 전부 검사이고 검사는 plugin 의 것이다. `Guard` 가 `admits_steps` 와 `admits_depth` 로 묻고 `polytime-plugin-fuel` 이 `turn_step_limit`·`turn_depth_limit` 로 답한다. 기본 구현이 전부 admit 이므로 plugin 을 하나도 조립하지 않는 빌드는 비교를 내지 않는다. 벤치마킹이 그 빌드이며, 그래서 측정은 검사를 재지 않는다. 기계가 천장을 필드로 들면 그 비교가 모든 측정 안으로 따라 들어온다.

**`Demands::met_by` 는 `host_call` 과 `indirect_call` 을 반드시 읽는다.** 그 둘을 빠뜨리면 호스트를 부르는 record 가 GPU 에 배치되고 한 directive 뒤에 거부된다. 배치가 답한 machine 이 그 record 를 실제로 받는다는 것이 `Placement` 전역성의 전제이므로, `met_by` 는 모든 demand 를 읽는다.

**비순차 기계가 필요로 하는 것들도 필드다.** `region` 만으로는 부족하다. GPU 가 빠른 이유는 같은 순서를 수천 레인이 동시에 밟는 것인데 trait 에 무엇이 병렬인지가 없다. 그래서 `Capabilities` 는 `lanes`(실행 폭), `spaces`(주소 공간 수), `atomic_scope`(원자 연산이 닿는 범위), `entry: Entered | Triggered`(진입인가 디스크립터인가), `registered_window: bool`(버스에 등록된 창인가)를 갖는다. warp 이 균일한 분기인지는 그래프 최적화가 증명하는 성질이므로 `Attributes` 의 `UNIFORM_BRANCH` 다. 그리고 **record 는 끝났다 다시 시작할 수 있어야 한다**, GPU 는 커널이 호스트를 부를 수 없어서, DPU 는 doorbell 과 완료 폴링 사이에 다른 스레드를 돌려야 해서 같은 것을 요구한다. 중단과 재개는 이미 PolyASM 에 있다: work 수명주기의 `poll` 이 `Pending` 을 답하는 것이 곧 중단과 재개이며, 이음매는 그 위에 선다.

**`Machine` 은 `&mut [T]` 와 `const usize` 제네릭 위에 선다.**

## `Guard` 와 `Plugin`, 읽는 절반과 쓰는 절반

검증과 재작성은 다른 일이며 서명이 둘을 갈라 말한다. `transform` 은 IR 을 고치므로 `P` 를 필요로 하고, `admits_*` 와 `refuse` 와 `settled` 는 `P` 없이 답한다. **backend 는 읽는 절반만 쓴다**, 어떤 backend 도 `transform` 을 부르지 않으므로, 하나로 묶으면 backend 가 쓰지도 않는 `P` 를 서명에 끌고 다니게 된다.

`Guard` 는 IR 을 이름하지 않는 읽는 절반이며, 이 저장소가 이미 `guard-fuel`, `guard-bounds` 로 쓰는 그 어휘다. `Plugin<P>: Guard` 가 거기에 `transform` 을 더한다. Backend 는 `impl Guard` 를 받고, plugin 을 조립하는 쪽만 `P` 를 안다.

## 이음매

**교차 machine 호출은 host 매개 호출로 접는다.** 오프로딩된 함수를 host 연산과 같은 경계로 진입시키면 `polyasm-format::syscall` 의 ABI 를 그대로 쓰고, 어느 machine 도 상대의 호출 규약을 알 필요가 없다. 비용은 `Placement` 의 `from` 이 구조적으로 처리한다.

## 폭과 툴체인

**PolyASM 은 폭을 타겟으로 가진다.** `polyasm32` 과 `polyasm64` 와 `polyasm` 셋을 공급하며, 앞의 둘은 주소가 몇 비트인지를 타겟이 말하고 마지막 하나는 폭을 열어 둔 채 그 결정을 배치까지 미룬다. 셋 다 자기 툴체인을 갖고 `hack/polytime/install-toolchain.sh` 가 셋 다 세운다. 한 `.poly` 가 여러 가속기를 동시에 쓰려면 32비트만 이름할 수 있는 장치와 64비트를 이름하는 호스트가 같은 프로그램 안에 들어와야 하고, 폭을 타겟이 말할 때 그 공존이 성립한다.

**선형 메모리에 페이지가 없다.** 링커가 정한 크기가 곧 그 프로그램의 메모리이고 실행 중에 자라는 길이 없다. 그래서 `Capabilities` 가 페이지 수를 말할 자리를 갖지 못하고, 경계 검사는 한 번 고정된 상한과의 비교 하나가 된다. FPGA 로 합성되는 레코드와 eBPF 검증기를 지나는 레코드가 자라는 메모리를 표현하지 못하므로, 페이지는 이식성을 가장 좁은 대상에 맞춰 잃는 자리다.

**바이트코드는 어느 형식과도 호환을 지지 않는다.** 새 인코딩은 폭과 페이지 부재를 전제로 처음부터 정해지고, 다른 어느 `.poly` 를 읽을 의무도 갖지 않는다. 호환을 지키려면 페이지가 남고 폭이 헤더의 값이 되며, 둘 다 이 설계가 버리려는 것이다. **호환을 위한 기능은 전부 사라진다.** 다른 형식을 읽는 경로, 형식을 구분하는 버전 필드, 낡은 철자를 받아 주는 별칭, 옮겨 가는 길을 여는 변환기, 페이지를 말하는 모든 표면이 대상이다. 남는 것은 새 인코딩 하나를 읽고 쓰는 길 하나이며, 읽는 쪽은 무엇을 만났는지 묻는 대신 그 하나를 곧바로 해석한다.

## 파사드

**`polytime` 은 파사드다.** 조립과 재수출이 전부이고, 실행 로직은 그 일을 정의하는 crate 에 산다. Frontend 와 Plugin 과 Backend 와 Machine 을 골라 엮어 하나의 진입점으로 내보내는 층이며, 그 층의 두께는 `.poly` 하나를 받아 고른 조합으로 돌리는 데 필요한 만큼이다.

그래서 machine 이름을 가진 모듈은 `polytime-machine-*` 에 살고, 실행 방식을 고르는 모듈은 `polytime-backend-*` 에 살며, 선형 메모리와 시스템 호출과 한도는 `Environment` 를 구현하는 crate 에 산다. 같은 이름이 파사드와 정의 양쪽에 있으면 둘 중 하나는 낡은 채로 남고, 어느 쪽이 도는지는 feature 조합이 정한다.

`polytime/src/lib.rs` 에는 `Runtime` 관련 struct 와 그 메소드만 있다. `consts` 와 `global` 은 규약이 요구하므로 함께 있고, 그 밖의 이름은 각자를 정의하는 crate 에 있다. 파사드가 재수출하는 것은 자기 진입점이다.

**feature gate 는 파사드에만 있다.** `#[cfg(feature = "runtime-jit")]` 도, `#[cfg(feature = "guard-verify")]` 도, `#[cfg(feature = "compiler-cranelift")]` 도 `polytime` 바깥에 자리를 갖지 못한다. 무엇을 넣고 뺄지 고르는 일이 조립이고 조립이 파사드의 일이므로, 정의하는 crate 는 자기가 무엇인지만 말하고 언제 쓰이는지를 말하지 못한다. 한 crate 가 자기 안에서 feature 로 갈라지면 그 crate 는 두 개의 서로 다른 코드가 되고, 어느 쪽이 도는지는 소비자가 켠 조합이 정한다.

조립은 타입으로 한다. `Machines<P>` 가 튜플이고 `ChainPlugin<T1, T2>` 가 순서를 지고 `impl Trait for ()` 가 노옵이므로, 한 조합은 타입 하나로 적히고 그 타입이 곧 그 실행의 이름이다.

## 전 범위 규약

- trait 이름은 널리 알려진 표준 명사다. 아무것도 하지 않는 구현은 `()` 다.
- PolyASM 바이트코드 spec 상수의 정의처는 `polyasm-format` 이다.
- 타입 매개변수는 trait 에 산다. `dyn` 으로 저장하는 trait 은 object-safe 를 유지하고 `&mut T` / `Box<T>` 포괄 구현을 제공한다.
- **모든 crate 가 `src/consts.rs` 와 `src/global.rs` 를 갖는다.** 담을 것이 없는 crate 에서는 비어 있음을 모듈 문서가 말한다. `const` 의 집은 `src/consts.rs`, `static` 의 집은 `src/global.rs` 이고, vis → 알파벳 순으로 정렬하며 항목 사이에 빈 줄이 하나 있고 각각이 무엇이며 왜 그 값을 갖는지를 문서화한다. **정렬 단위는 속성과 항목을 묶은 블록이다.**
- 구현체 옵션은 각 crate 의 clap struct 로 `long` + `env` + 기본값을 갖고, **기본값은 `crate::consts::_` 를 가리킨다.** 튜닝 값도 상수이고 상수의 집은 `consts.rs` 다.
- `cfg` 분기의 유일한 자리는 `polytime` 의 feature/noop 선택이다.
- **panic 은 polyasm 과 polytime 어디에도 자리가 없다.** `unwrap`, `expect`, `panic!`, `unreachable!`, `todo!`, `unimplemented!`, 그리고 덫이 되는 색인과 슬라이싱은 전부 실패를 값으로 답하는 형태가 된다. 실패는 호출자가 읽는 `Result` 이고, 색인은 `get` 이며, 타입이 이미 배제한 경우도 `Result` 로 답한다. 시험 코드는 단언을 그대로 쓴다.
- 오류는 `wasm-direct-core` 의 `Result` / `error!` / `bail!` 로 나른다. 로그는 `tracing` 이며 `tracing` 과 `tracing-debug` feature 로 gate 한다.
- 의존은 `{ workspace = true }` 이고 `path` 의 자리는 워크스페이스 루트다. 각 crate 가 자기 `[features]` 에 `default = []` 를 적는다.
- 줄 주석의 유일한 자리는 `// SAFETY:` 이며, `unsafe` 블록마다 왜 안전한지를 그 자리에 적는다.
- **crate 경계를 넘는 작은 함수는 `#[inline]` 을 단다.** 제네릭 함수는 호출하는 crate 에서 단형화되므로 이미 후보이지만, 비제네릭 함수의 본문은 LTO 없이는 그 crate 안에만 보인다. 이 파이프라인은 crate 를 가로지르는 trait 구현으로 조립되므로 `Program::instruction`, `Machine::select`, `Guard::admits_*` 같은 호출이 뜨거운 루프 안의 진짜 호출이 된다. 접근자, 위임, `()` 구현처럼 본문이 한 줄인 것에는 반드시 단다. 본문이 크고 한 자리에서만 불리는 함수는 그대로 둔다.

- **없을 수 있는 값은 `Option<T>` 다.** 값 하나와 유효성을 말하는 불리언 하나를 나란히 두는 대신 타입 하나가 둘을 말한다. `paged: bool` 과 `page_bytes: u32` 처럼 두면 `paged: false, page_bytes: 4096` 이라는 표현 가능한 거짓말이 생기고, 읽는 쪽마다 둘을 함께 확인해야 하며, 한쪽만 갱신하는 변경이 조용히 통과한다. `page_bytes: Option<u32>` 는 그 상태를 아예 표현하지 못한다. 같은 규칙이 `counted: bool` 과 사이클 수, 그리고 값의 부재가 의미를 갖는 모든 자리에 적용된다. **부재는 타입이 말한다.**

- **`0` 과 `MAX` 는 그냥 수다.** `NO_STEP = u32::MAX`, `NO_INDEX`, `page_bytes = 0`, `LINK_REGISTER_SENTINEL` 처럼 어떤 값을 "없음"으로 읽는 관습은 동반 플래그와 같은 결함이다. 그 값이 진짜로 나올 수 있는 자리에서는 구분이 사라지고, 확인하지 않은 경로는 센티널을 데이터로 다루며, 산술 한 번이 조용히 유효한 값을 없음으로 바꾼다. 없음은 `Option<T>` 이고, 열린 집합은 열거형이다. 센티널은 **바이트코드 인코딩이 요구할 때만** 존재하며, 디코드 경계에서 `Option` 이 되어 경계 안쪽에 머문다.

  **상수의 이름은 값이 무엇을 뜻하는지 말한다.** `ZERO`, `ONE` 처럼 값을 그대로 읽은 이름은 리터럴 금지를 만족하는 대신 피해 가며, 문서 주석이 이미 옳은 이름을 담고 있는 경우가 대부분이다. `b'0'` 은 `ASCII_DIGIT_ZERO` 이고, `LANGUAGE_NONE: &str = ""` 은 `Option<&str>` 이다. 판단선은 하나다. 필드마다 값이 정직하게 읽히는 빈 집계와 빈 비트 집합은 그 자체로 값이므로 상수로 남고, "여기 아무것도 없다" 를 뜻하려고 고른 값은 부재이므로 `Option<T>` 가 된다.

  **`as`, `::MAX`, `::MIN`, `0`, 그리고 이름 없는 리터럴은 영구히 감시 대상이다.** 규칙은 한 번 훑고 끝나는 종류를 넘어선다. 새 코드가 들어올 때마다 다시 들어오므로, 규칙을 아는 손도 같은 검사를 받는다. **어떤 작업이든 그 다섯을 훑는 것이 포함된다.** 리터럴은 그 값이 왜 그 값인지를 이름과 문서가 말하는 `consts.rs` 의 상수가 되고, 남는 것은 그 자리에서만 뜻을 갖는 색인과 길이뿐이다.

- **수치 변환은 `wasm_direct_core::primitive::Primitive` 를 지난다.** 결과가 무엇인지 이름이 말하는 형태를 쓴다. 변환이 타입으로 이미 무손실인 자리는 `ShortPrimitive::to_usize` 와 `BigPrimitive::from_usize` 가 답한다. 두 trait 의 경계가 곧 손실이 없다는 증명이므로 그 자리에서 `Option` 을 답하는 것은 있지도 않은 실패를 지어내는 일이다. 좁아질 수 있는 자리는 `try_to_usize` 와 `try_from_usize` 가 `Option` 을 답하고 호출자가 그 경우를 다룬다. 경계가 구성으로 이미 증명된 자리는 `to_usize_unchecked` 와 `from_usize_unchecked` 를 `unsafe` 블록 안에서 쓰고 `// SAFETY:` 한 줄이 무엇이 증명하는지 적는다. 증명된 경계를 `Result` 로 바꾸면 호출자가 지어낸 실패를 끝까지 나르게 된다. 포화가 옳은 자리에만 `to_usize_or_max` 를 쓰고, `to_u64`·`to_signed`·`to_unsigned` 처럼 폭이나 부호가 정해진 자리에는 그 이름들을 쓴다. `as` 는 어디에도 등장할 자리가 없고 우회로도 없다. 한 글자가 잘라내기와 부호 재해석과 포화 손실을 모두 덮는데 그 셋은 서로 다른 결정이며, `u64` 를 `u32` 로 `as` 하는 코드는 자르겠다고 말한 적 없이 자른다. **경계에서 값을 잃을지 여부는 호출자가 이름으로 밝힌다.**

- **`impl` 안의 메소드 사이에는 빈 줄이 하나 있다.** 두 메소드가 붙어 있으면 어디서 하나가 끝나고 새 것이 시작하는지를 문서 주석의 위치가 결정하고, 정렬과 삽입은 속성을 엉뚱한 항목 위에 올려놓는다. `use` 와 `mod <ident>;` 는 목록이므로 묶여 있다.

- **모든 항목이 `///` 문서 주석을 갖는다.** 메소드, 연관 타입, 연관 상수, 타입, 함수, `const`, `static` 전부. 무엇인지에 더해 **왜 그러한지**를 적는다. 상수는 왜 그 값인지, 메소드는 왜 그 서명인지, 연관 타입은 왜 구현체가 답하는지. 되돌리려는 사람이 무엇을 깨뜨리는지 알 수 있게 하는 것이 문서 주석의 목적이다.
- **문서 주석은 안내다.** 코드는 바뀌고 주석은 따라 바뀌지 않으므로, **증거는 측정과 컴파일러와 테스트다.** 문서 주석은 무엇을 볼지 알려주고, 무엇이 참인지는 측정과 컴파일러와 테스트가 정한다.
- 벤치마크 시나리오 이름과 호스트 하네스 이름 규약은 하네스의 것이다. 픽스처는 `tests/` 에 살며 시험하는 모양으로 이름한다.
- 툴체인 빌드는 `hack/polytime/install-toolchain.sh` 하나다.
- 런타임은 전부 이 저장소의 것이다, wasm fallback 도, uBPF 도, Verilog 에뮬레이터도 직접 만든다.

## 갈래는 타입이 진다

나열은 `enum` 이다. 이름 하나에 값 하나를 주는 상수 묶음, 문자열로 갈래를 적는 자리, 서로 배타적인 `bool` 여럿이 전부 여기 걸린다. `match` 가 빠짐없음을 컴파일러에게 증명받는 것이 대가로 얻는 것이고, 새 갈래가 늘면 읽는 자리가 모두 붉어진다.

정수로 갈래를 나누는 자리는 `#[repr(T)]` 를 단 `enum` 이다. 와이어 형식이나 명령 인코딩이 특정 폭을 요구하면 `repr` 이 그 폭을 이름하고 값과 이름이 한 자리에 선다. 정수 상수 옆에 해석하는 `match` 를 따로 두면 둘이 말없이 어긋난다.

정수와 오가는 길은 `num_enum` 이 낸다. `IntoPrimitive` 가 나가는 길이고, `TryFromPrimitive` 가 들어오는 길이며 어느 갈래도 이름하지 않는 값을 답으로 돌려준다. `UnsafeFromPrimitive` 는 호출자가 그 값이 이 타입에서 나왔음을 이미 증명한 자리의 길이고 `// SAFETY:` 가 그 증명을 적는다. 손으로 쓴 `match` 는 갈래가 늘 때 조용히 뒤처지고, 파생된 길은 갈래와 함께 자란다.

깃발은 `bitflags` 다. 여러 개가 동시에 설 수 있는 것은 열거를 넘어 집합이며, 겹침과 빠짐을 답하는 것은 손으로 적은 시프트와 마스크를 넘어선다.

레지스터의 종류와 번호도 같은 규칙을 받는다. 종류는 파일이 셋이므로 `enum` 이고, 뱅크를 모르는 번호 하나는 세 파일 가운데 어느 것도 이름하지 못한 채로 남는다. 번호는 집합이 정해진 곳에서 `enum` 이며, `#[repr(u8)]` 이 인코딩이 요구하는 폭을 이름한다. 갈래가 이백쉰여섯인 게스트 레지스터처럼 열거가 읽기를 해치는 자리는 폭을 지닌 newtype 이 대신하고, 그 타입만이 값을 만들며 만드는 자리가 범위를 한 번 확인한다. 어느 쪽이든 파일과 번호는 타입이 함께 나른다.

`enum` 과 `Option` 은 논리 오류를 컴파일 시각에 끊는 도구이므로 최대한 적극적으로 쓴다. 뒤집으면 규칙이 하나로 선다. **`const` 나 `static` 이나 리터럴을 `enum` 이나 `Option` 없이 두려면 그 이유가 분명해야 하고, 그 이유는 항목의 문서에 적힌다.** 폭이나 상한이나 저장 공간의 크기처럼 값 자체가 답인 자리가 그런 자리이고, 갈래를 이름하거나 부재를 뜻하거나 여럿 중 하나를 고르는 자리는 값이 답인 자리를 넘어선다. 이유가 적히지 않은 나열은 타입이 되기를 기다리는 나열이다.

## 판정은 도구의 답에 있다

기계가 낸 것을 대상의 진짜 도구에 넘기는 것이 검증이다. 도구를 부르는 시험은 그 도구가 무엇을 답하는지를 세고, 어떤 수를 세는지가 시험 이름에 들어간다. 살아남는 플립플롭 수, SASS 안의 적재와 저장 수, 거부된 인코딩 수가 그 수다. 종료 상태는 도구가 자기 일을 마쳤다는 것만 말하고, 대상이 옳은지는 도구의 답이 말한다.

`yosys ... synth` 는 선언 없는 식별자를 암묵 선언하고 경고만 낸 뒤 0 을 답하므로 `read_verilog -sv -noautowire` 를 준다. `ptxas -o /dev/null` 은 몸이 통째로 삭제된 커널에 0 을 답하므로 `cuobjdump -sass` 로 명령을 센다. `llvm-mc -triple=x86_64 -disassemble` 은 거부를 warning 으로 적고 0 을 답하므로 `invalid instruction encoding` 이 몇 번 나오는지를 센다.

그 시험은 돌연변이로 확인한 뒤에야 선다. 방출을 한 자리 망가뜨려 시험이 붉어지는 것을 보기 전까지, 통과는 대상이 옳다는 뜻과 시험이 눈을 감는다는 뜻을 함께 담는다. 도구가 이 기계에 있는지도 `PATH=/nonexistent` 로 확인한다. 부재가 통과로 새면 그 시험은 영영 침묵한다.

방출기는 자기가 낸 바이트를 대상의 도구가 무엇으로 읽는지로 판정된다. 시험이 견주는 두 값이 모두 같은 소스의 상수인 자리는 소스가 통째로 틀려도 통과하므로, 주장은 방출된 바이트에 닿는다.

## 손잡이는 자기가 켜는 플러그인의 것이다

연료도 비용도 호출 깊이도 사이클도 플러그인이 답하는 질문이고, 플러그인은 벤치마킹에서 어떤 형태로도 쓰이지 못한다. 엔진 builder 가 그 손잡이를 지면 플러그인이 꺼져 있어도 개념이 측정되는 빌드에 컴파일되어 들어간다.

손잡이는 자기가 켜는 플러그인의 clap struct 에 산다. 그 crate 를 링크하지 않은 빌드는 손잡이도 개념도 없이 선다. 같은 이유로 계량이 방출된 코드에 남지 못한다. 프레임 서두에서 슬롯 하나를 깎고 넘침을 분기하는 것은 프레임을 세우는 모든 몸체가 명령 넷을 치르는 것이고, 그 넷은 플러그인이 꺼진 측정에서도 그대로 돈다. 상한을 세우는 코드는 요구한 플러그인이 켜졌을 때만 방출된다.

값이 옵션이나 매개변수로 들어오면, 그 값이 답을 바꾸는 자리에 닿거나 그 옵션이 사라진다. 값을 버리는 옵션은 없는 옵션보다 나쁘다. 없는 옵션은 상한이 서지 않았음을 그 부재로 말하고, 버리는 옵션은 상한이 섰다고 말하면서 서지 않는다. `#[allow(unused_variables)]` 가 붙는 순간부터 컴파일러가 그 자리를 지키기를 그만두므로, `reason` 없는 `allow` 는 전부 같은 질문을 받는다.

지연 모형도 예산과 기계장치가 같다. 명령마다 포트를 가르고 가격표에서 값을 꺼내 누산하는 것은 `plugin-cost` 의 `charge_class` 와 `spent` 가 하는 일이다. 누산은 플러그인으로 가고 가격표는 기계에 남는다. 합성된 설계가 한 명령에 몇 사이클을 쓰는지는 하드웨어가 강제하고, 그 값을 무엇에 쓸지가 플러그인의 질문이며, `Capabilities::timing` 이 선언하는 자리다.

## 상한은 언제나 `Option` 이다

연료도 사이클도 단계 수도 호출 깊이도, 상한을 담는 자리는 `Option` 이다. 상한을 두지 않는 실행과 아주 큰 상한을 둔 실행은 다른 답이고, 예약된 큰 수가 둘을 같게 적으면 그 차이를 읽는 코드가 없어진다. `u64::MAX` 나 그에 준하는 수가 "사실상 무한" 을 뜻하는 자리는 전부 `None` 이다.

플러그인을 링크하는 것과 상한을 쓰는 것은 다른 말이다. feature 가 열린 빌드는 그 플러그인을 쓸 수 있을 뿐이고, 쓸지는 실행마다 정해진다. 그러므로 상한은 feature 뒤에서도 `Option` 으로 서고, 켜진 빌드의 기본값은 `None` 이다. feature 를 상한의 유무로 읽으면 그 빌드로 잰 수는 상한을 치른 수가 되고, 같은 바이너리로 상한 없이 재는 길이 사라진다.

`Option` 은 그 값이 답을 바꾸는 자리까지 그대로 간다. 중간에서 `unwrap_or` 로 큰 수를 채우면 부재가 다시 수가 되어 처음 자리로 돌아간다. 상한을 읽는 순환은 `Some` 일 때만 검사를 지나고, `None` 이면 그 검사가 방출과 실행 양쪽에서 사라진다.

## 기계는 요구를 선언하고 추론은 플러그인이 진다

`Capabilities::requires` 가 기계의 방출이 딛는 플러그인을 `polyasm_format::plugin::Role` 로 이름한다. 커널 eBPF 는 모든 루프가 끝남을 보인 몸만 받고, 증명을 세우는 코드는 루프가 통째로 자기 주제인 플러그인의 것이다. 기계 안에 추론의 사본이 서면 한 질문에 두 답이 생기고 둘이 갈라진다.

요구는 사슬이 조립되는 자리에서 한 번 검사되고, 사슬에 없는 이름은 레코드마다를 넘어 그 대상을 통째로 거절한다. 한 번 거절하는 것은 어느 플러그인이 없는지를 말하고, 레코드마다 거절하는 것은 아무것도 증명하지 못한다는 말만 남기고, 그 말은 진짜 무한 루프를 가진 몸이 받는 답과 같다.

`Capabilities::context` 는 스케줄러가 몸을 빼앗을 수 있는지를 진다. `None` 은 몸이 자기 끝까지 달리는 자리, `Cooperative` 는 몸이 스스로 이름한 지점에서 넘기는 자리, `Preemptive` 는 어느 두 걸음 사이에서든 빼앗기는 자리이고, 뒤의 것은 앞의 것이 허용하는 모든 것을 허용한다. `bool` 둘로 적으면 문맥 전환을 거부하면서 축출을 주장하는 기계를 적을 수 있고, 그런 짝은 어느 실리콘에서도 자리를 잃는다.

기본은 `None` 이고 모든 대상이 답할 수 있는 자리가 거기다. 값은 방출이 정하고 아래에서 발견되지 못한다. 임시값이 기계가 이름한 적 없는 호스트 레지스터에 사는 몸은 이어질 수 없고, 그 사실을 밖에서 들여다볼 방법이 없다. 넓게 답하려면 그 모든 상태가 어디 사는지 이름할 수 있어야 한다. 측정은 `None` 에서만 돈다.

## 게스트 메모리의 기준 주소는 커널이 고르고 게스트가 받는다

호스트가 `mmap` 을 주소 없이 부르고 커널이 답한 자리를 쓴다. `MAP_FIXED_NOREPLACE` 와, 어느 범위가 매핑 가능한지 세 아키텍처를 셈해 적는 어서션은 함께 자리를 잃는다. 상수로 적힌 기준 주소는 이 저장소에서 자리를 잃는다.

게스트는 그 값을 링크 시각에 심볼로 받는다. 진입이 심볼의 주소를 얻고 그 내용을 읽는 두 걸음이므로, 호스트가 매핑한 뒤 그 자리에 답을 써 넣으면 게스트는 실행 시각의 값을 집는다. 값은 진입마다 한 번 읽히고, 몸체는 이미 그 레지스터를 색인 기준으로 읽으므로 한 번의 덧셈으로 게스트 주소가 풀린다는 성질이 그대로 선다.

심볼은 강한 미정의다. 채워지지 않은 기준 주소는 0 이고, 0 은 게스트의 모든 접근이 호스트의 첫 페이지를 치는 주소다. 심볼을 내보내지 않는 호스트는 그 `.so` 를 열지 못하고, 어긋남이 조용한 오염에서 적재 실패로 옮겨간다.

쓰기는 어느 게스트가 돌기 전에 한 번 끝나고, 매핑과 게시가 한 자리에 선다. 예약은 자기로 잘린 모든 일감보다 오래 살고 그 관계가 타입으로 보인다. 커널이 자리를 고르므로, 해제된 매핑의 주소를 든 게스트는 곧바로 남의 메모리를 읽는다.

`.poly` 헤더가 나르는 기준 주소는 요청이다. 신뢰 0 인 이미지가 자기가 놓이고 싶은 자리를 말하고, 받아들일지는 호스트가 정한다.

## 시스템 호출은 `wasm-direct-core` 가 가진 것을 먼저 쓴다

커널의 번호와 깃발은 대상이 강제하는 값이며 이 저장소가 정하는 자리를 넘어선다. 같은 값을 두 곳에 적으면 한쪽만 고쳐지는 날이 온다. 예약과 보호 변경과 잠금은 `wasm-direct-core` 의 `mmap` 을 지나고, 파일과 시간과 스레드와 신호도 같다. 호스트에게 무엇을 시키는 철자는 `wasm-direct-core` 의 것이고 `polytime` 은 쓰는 쪽이다.

`polytime` 이 신뢰 0 인 바이트코드를 얹는 자리라는 사실은 무엇을 부르는지와 별개로 선다. `machine-host` 에 남는 것은 core 의 답이 닿지 않는 자리뿐이고, 남긴다면 core 의 답이 어디서 끊기는지가 그 항목의 문서에 적힌다.

## 매핑과 그 주소는 한 상태 기계다

프로세스 전역에 앉은 쓰기 가능한 `static` 이 매핑의 주소를 진다면, 그 값은 주인이 없다. 어디서든 쓰이고, 아무 예약과도 묶이지 않으며, 매핑이 사라진 뒤에도 같은 비트로 남는다. 타입이 답해야 할 것을 관례가 답하는 자리다.

**예약과 게시된 주소가 한 타입의 두 상태다.** 매핑 전에는 주소를 읽는 길이 닫혀 있고, 매핑이 그 길을 여는 유일한 전이이며, 해제가 그 길을 닫는 유일한 전이다. 상태가 타입으로 갈리면 "매핑 전" 과 "매핑 뒤" 를 같은 값으로 적을 길이 없고, 순서를 어긴 코드는 컴파일에서 멈춘다.

내보내는 심볼은 그 상태 기계의 창이지 저장소가 아니다. 게스트가 그 자리를 읽는 것은 인터페이스가 요구하는 모양이며, 값을 소유하고 수명을 지는 것은 예약이다. 게시는 매핑 전이의 일부이고, 예약이 살아 있는 동안만 그 창이 값을 보인다.

**전역 가변 상태는 설계에서 자리를 잃는다.** 값이 하나뿐이라는 사실과 전역이 옳다는 것은 별개다. 하나뿐인 값에도 주인이 있고, 그 주인이 언제 값을 만들고 언제 거두는지가 타입에 적힌다.

## 게스트는 쓰레드마다 돌고 저마다 메모리를 갖는다

한 프로세스가 여러 쓰레드에서 게스트를 동시에 돌린다. 선형 메모리 하나를 여러 쓰레드가 나눠 쓰면 한 게스트가 다른 게스트의 바이트를 읽고 쓰고, 샌드박스가 서는 이유가 정확히 그 자리다. `.poly` 의 모든 항목과 실행 논리가 신뢰 0 이라는 규칙은 게스트 하나를 넘어 게스트들 사이에서도 그대로 선다.

**매핑은 게스트를 도는 쓰레드마다 하나다.** 예약과 그 길이와 게시된 기준 주소는 프로세스를 넘어 쓰레드의 것이다. 프로세스에 하나뿐인 워드로 기준 주소를 게시하면 마지막에 매핑한 쓰레드가 이기고, 한 쓰레드가 자기 매핑을 놓을 때 쓰는 0 이 다른 쓰레드의 게스트를 주소 0 으로 보낸다.

**창은 쓰레드 지역이다.** 게스트가 심볼로 읽는 모양은 그대로이고, 그 심볼이 가리키는 워드가 쓰레드마다 자기 것을 답한다. 진입이 값을 한 번 읽어 레지스터에 담으므로, 몸체의 접근은 그 레지스터만 읽는다.

**길이도 같은 자리에 산다.** 한 번만 쓰이는 프로세스 전역 값으로 두면 두 번째 쓰레드의 게스트가 첫 번째의 크기를 자기 것으로 읽는다. 매핑을 진 값이 그 길이도 지고, 둘이 같은 전이에서 함께 선다.

**동시성은 `Capabilities::context` 와 다른 축이다.** `context` 는 한 몸이 도는 도중에 빼앗길 수 있는지를 말하고, 동시성은 여러 몸이 함께 도는지를 말한다. 문맥을 갖지 못하는 대상도 쓰레드마다 하나씩 돌 수 있고, 두 축은 서로에게서 자유롭다.

## 게스트가 심볼로 읽는 것은 전부 쓰레드의 것이다

게스트가 프로세스 전역 워드로 읽는 것이 둘이다. 기준 주소 창 여덟 바이트와 레지스터 파일 천사십 바이트이며, 진입 스텁이 후자를 `lea` 한 명령으로 잡는다. 그 명령은 자기 위치에 상대적이므로 모든 쓰레드가 같은 천사십 바이트를 잡는다.

**레지스터 파일이 더 무겁다.** 그 안에 정수와 부동과 벡터 뱅크 아흔여섯과 게스트 스택 포인터와 디스패치 포인터 둘이 함께 산다. 두 게스트가 동시에 진입하면 서로의 인자 슬롯과 답 슬롯과 같은 스택 포인터를 쓰므로, 남의 바이트를 읽는 것을 넘어 진입 첫 명령부터 서로를 덮는다.

**셋이 함께 쓰레드의 것이 된다.** 매핑과 그 길이와 창을 옮기면서 레지스터 파일을 두고 오면, 쓰레드마다 다른 곳에 매핑해 놓고 게스트는 전부 마지막으로 쓴 쓰레드의 주소를 읽는다. 절반만 옮긴 배치는 옮기기 전보다 나쁘다.

**옮기는 열쇠는 방출기다.** 게스트가 심볼로 읽으므로 그 워드가 쓰레드 지역이 되려면 `.so` 가 TLS 로 읽어야 하고, `dlopen` 된 모듈의 TLS 접근은 general-dynamic 하나뿐이다. `lea` 한 명령이 `lea` 와 `__tls_get_addr` 호출과 `.tdata`·`.tbss` 구역과 TLS 재배치로 바뀐다. 값은 진입마다 한 번 읽혀 레지스터에 담기므로, 그 비용은 진입의 것이고 몸체의 접근은 그대로 레지스터만 읽는다.

## 생성된 wrapper 의 안전성은 받는 슬롯이 정한다

`wasm-direct-bindgen` 이 trait 메소드마다 내는 wrapper 는 반환 슬롯 포인터 `__ret` 를 무조건 받아 역참조한다. 그런데 그 wrapper 의 `unsafe` 여부를 trait 메소드에서 물려받으므로, 안전한 trait 메소드가 **raw 포인터를 역참조하는 공개 안전 함수**를 낳는다. 호출자가 아무 포인터나 `unsafe` 없이 건넬 수 있다.

**두 질문이 섞여 있다.** trait 메소드의 안전성은 그 몸이 무엇을 하는지에 관한 것이고, wrapper 의 안전성은 자기가 받는 ABI 슬롯이 유효한지에 관한 것이다. 몸이 안전해도 슬롯은 호출자가 대는 것이므로, wrapper 는 몸과 무관하게 그 슬롯에 대한 의무를 진다.

**그러므로 생성된 wrapper 는 언제나 `unsafe` 다.** `__ret` 를 받는 한 그 의무가 사라질 자리가 없고, 안전한 철자를 원하면 슬롯을 받지 않는 다른 wrapper 가 그 자리에 선다.

같은 물음이 이 나무의 다른 생성 코드에도 걸린다. **호출자가 대는 포인터를 역참조하는 함수는 그 사실만으로 `unsafe` 이고, 그 crate 가 감싸는 대상이 안전한지는 다른 질문이다.**

## 게스트 주소의 폭은 대상이 답하고 표는 그 자리를 이름한다

닫힌 syscall 표가 인자마다 스칼라 타입을 적고, 그와 별개로 `pointers` 비트마스크가 어느 인자가 게스트 주소인지 이름한다. 두 답이 한 슬롯을 두고 서 있고, 스칼라 쪽이 `I32` 로 못박혀 있어 예순네 비트 포인터를 가진 대상이 자기 컴파일러의 산출물을 거부한다.

**표는 이미 답을 갖고 있다.** `pointers` 가 그 슬롯을 주소로 이름하므로, 그 슬롯의 폭은 대상의 포인터 폭이지 표가 적을 값이 아니다. 같은 표가 세 폭 전부를 섬기고, 주소 슬롯에 적힌 스칼라는 그 이름과 어긋날 수 있는 두 번째 진술이라 사라진다.

**표를 폭마다 둘로 늘리는 길은 닫혀 있다.** 두 표는 같은 연산 집합을 두 곳에 적는 것이고, 한쪽만 고쳐지는 날이 온다. 바이트코드 spec 상수가 `polyasm-format` 하나에만 살아야 하는 것과 같은 이유다.

스칼라가 답하는 것은 주소를 벗어난 인자다. 폭이 대상을 따르는 것은 주소뿐이고, 세는 값과 깃발과 서수는 어느 대상에서나 같은 폭으로 지나간다.

## 신호는 기록하는 자리와 함께 선다

기록하는 자리 없이 선 수집기는 언제나 부재를 답한다. 읽는 보고서가 그 부재를 무사고로 적는데, 그 문장은 사건이 일어나지 않는다는 뜻과 아무도 보지 않는다는 뜻을 함께 담는다. 값을 버리는 옵션이 없는 옵션보다 나쁜 것과 같은 자리다.

**수집기는 기록하는 자리와 함께 서거나 함께 사라진다.** 기록기가 설 자리는 정책을 넘어 나무 안의 사실이다. 거부를 답하는 코드가 어딘가에 있고 수집기는 거기서 불린다. 그 자리를 찾지 못하면 그 사건이 이 나무에 존재하지 않는다는 뜻이며, 그때는 수집기가 사라진다.

쌍둥이가 있으면 답을 가리킨다. 한쪽이 기록 호출을 여럿 가지고 다른 쪽이 하나도 갖지 못하면, 비어 있는 쪽이 어디서 불려야 하는지는 채워진 쪽이 불리는 자리가 말한다.

## 세 대상은 폭 하나로 갈리고 나머지를 함께 답한다

`polyasm32-unknown-unknown` 과 `polyasm64-unknown-unknown` 과 `polyasm-unknown-unknown` 은
게스트 주소의 폭에서만 갈린다. 갈리지 않는 것을 대상마다 다시 적으면 두 진술이 한 사실을 두고
서고, 한쪽만 고쳐지는 날이 온다.

```yaml
polyasm32-unknown-unknown:
  pointer_width: 32
  llvm_target: wasm32-unknown-unknown
  endian: ~
  heap_bytes: ~
  memory_growth: false
  context: cooperative

polyasm64-unknown-unknown:
  pointer_width: 64
  llvm_target: wasm64-unknown-unknown
  endian: ~
  heap_bytes: ~
  memory_growth: false
  context: cooperative

polyasm-unknown-unknown:
  pointer_width: 32
  llvm_target: wasm32-unknown-unknown
  endian: ~
  heap_bytes: ~
  memory_growth: false
  context: cooperative
```

`heap_bytes` 가 `~` 인 것은 세 대상이 힙 크기를 정의하지 않는다는 뜻이다. 이미지가 자기 크기를
말하는 길은 `.poly` 가 신뢰 0 이므로 닫혀 있고, 링커가 기본값을 고르는 길은 아무도 묻지 않은
물음에 답하는 자리다. 크기는 호스트가 예약하며 게스트가 받는다.

`memory_growth` 가 거짓인 것은 선형 메모리에 페이지가 없다는 사실의 다른 얼굴이다. 자라는
메모리는 FPGA 로 합성되는 레코드와 eBPF 검증기를 지나는 레코드의 표현 밖이다.

`context` 가 협력적인 것은 이 나무가 축출을 쓰지 않는다는 선언이다. DPA 처럼 문맥 전환 자체를
갖지 못하는 대상이 있으므로 `Capabilities` 가 그 자리를 이름한다.

`endian` 이 `~` 인 것은 세 대상이 바이트 순서를 정의하지 않는다는 뜻이다. 순서를 묻는 것은
메모리 연산이고, 그 답은 명령 자체가 나른다. 레지스트리가 적재와 저장을 little 과 big 두
철자로 이름하고 원자도 폭마다 두 철자를 갖는다. 대상이 하나를 고르면 다른 철자를 가진 레코드가
자기 뜻을 잃는다.

`context` 가 협력적인 것은 이 나무가 축출을 쓰지 않는다는 선언이다. DPA 처럼 문맥 전환 자체를
갖지 못하는 대상이 있으므로 `Capabilities` 가 그 자리를 이름한다.
