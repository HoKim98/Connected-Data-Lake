# polytime 설계

> **이 문서는 조정자만 수정한다.** 구현하는 쪽은 읽기만 한다. 설계와 어긋나는 것을 발견하면 문서를 고치지 말고 보고하라, 코드가 틀렸는지 설계가 틀렸는지는 판단이고, 그 판단을 한 곳에서 내려야 설계가 하나로 남는다. 문서를 고쳐 코드에 맞추는 것은 설계를 없애는 가장 빠른 방법이다.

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

이 설계는 다음 반론들에 반증 가능한 답을 갖는다.

**"MLIR 을 다시 만든 것인가."** MLIR 은 컴파일러 내부 표현으로 산다. 여기서는 `.poly` 하나가 배포 단위이자 컴파일 단위이고 `polytime` CLI 가 `wasmtime` 처럼 `.poly` 를 직접 실행한다. **반증 시험**: MLIR 모듈을 다른 벤더의 런타임에 그대로 던져 실행시켜라. 결과는 거부다.

**"wasm 에 절차를 더한 것인가."** wasm 은 스택 기계 어휘로 `.so` 배치를 런타임에 위임하고, 닫힌 명령어 집합으로 FPGA 사이클을 명세 개정에 맡긴다. **반증 시험**: 같은 wasm 모듈의 한 함수를 커널 eBPF 로, 다른 함수를 Verilog 로 내고 둘이 서로를 부르게 하라. 결과는 거부다.

**"OpenMP 오프로딩과 같지 않은가."** 대상이 열려 있고, 적법성을 타입이 증명하며, 오프로딩 실패가 그 함수를 집에 남긴다. **반증 시험**: `#pragma omp target` 이 붙은 함수가 float 을 쓴다는 이유로 eBPF 를 거절당했을 때, 그 프로그램이 여전히 컴파일되고 그 함수만 호스트에 남는가. 그렇지 않다.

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
    fn machine_for(&self, program: &P, function: u32,
                   machines: &[Capabilities], from: u16) -> u16;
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

**`Instruction` 을 값으로 건네는 것**이 엔진 조합의 전제다. 참조로 주면 모든 엔진이 하나의 메모리 배치에 묶여 trait 옷 입은 struct 가 된다. 값이면 비트팩을 든 구현체는 읽을 때 풀고 디코드된 배열을 든 구현체는 복사한다. 내가 설계하지 않은 표현 위에 구현 가능하다는 성질이 여기서 나온다.

**`encoded()`** 는 항등 경로다. `Some` 이면 바이트째로 `.poly` 이고 걷지 않고 통과 복사한다. `.poly` → `.so` 와 `.rs` → `.poly` 가 둘 다 필요하므로 PolyASM machine 은 한 파이프라인의 출구에, PolyASM frontend 는 다른 파이프라인의 입구에 동시에 선다. 항등 경로가 통과 복사로 성립한다는 것이 이 trait 이 옳은 정보를 나른다는 증거다.

**`stage` 와 `commit` 이 따로인 것**은 fuel 과 cost 가 존재하기 위해서다. 치환만 있으면 없던 명령어를 더할 수 없고 `Nop` 을 덮어써도 마찬가지다. 삽입을 지연시키므로 진행 중인 순회의 색인과 모든 분기 목표가 살아남고, 수선은 `commit` 에서 구현체가 한 번에 한다. 목표 철자법은 구현체만 알기 때문이다. 고정 아레나 구현체는 `stage` 에서 거부하므로 재작성은 전부 적용되거나 전혀 적용되지 않은 채로 남는다.

**`Program` 은 호출의 피호출자를 답한다.** `fn callee(&self, record: u32, index: u32) -> Option<u32>` 로 레코드 서수를 답한다. `target` 은 레코드 **안의** 색인이고 `commit` 이 그렇게 수선하므로 거기에 서수를 넣으면 손상된다. `immediate` 에 얹는 것도 틀렸다. `immediate` 의 의미는 이미 opcode 마다 다르고, 별도 접근자는 `commit` 의 수선과 무관하게 남는다. 접근자가 빠지면 machine 은 호출이 어디로 가는지 알 수 없고, 컴파일되면서 호출이 아무 데도 가지 않는 코드를 낸다.

**`Machine` 은 `Environment` 를 상속한다.** `trait Machine<P>: Environment` 이며 그 반대가 아니다. `Machine` 이 선택과 마무리만 하는 `&self` 인터페이스가 되면 그 서명 어디에서도 선형 메모리가 나올 수 없으므로 포괄 구현이 불가능하고, 방향이 뒤집힌다. `capabilities` 는 `Environment` 에만 선언되고 `Machine` 이 물려받는다. 양쪽에 두면 모든 호출부가 모호해진다. `registers` 는 `&mut [u64]` 를 답한다. 길이는 `Machine::REGISTERS` 가 말하는 단 하나의 진술이다.

**버퍼 크기는 machine 이 미리 답한다.** `fn upper_bound(&self, program: &P, record: u32) -> usize` 가 그 레코드가 낼 수 있는 최대 emit 수를 답하고, 호출자가 그만큼 빌려준다. `upper_bound` 가 빠지면 호출자는 크기를 추측하고, `Extent` 는 그 추측을 담던 이름이다.

**배치의 답은 열거형이다.** `Placed` 는 `Machine(index)` 와 `Interpreted` 를 갖는다. 색인 0 에 "아무것도 옮기지 않음" 이라는 특별한 뜻을 붙이는 것은 센티널이며, 해석 실행이 최종 fallback 이라는 사실은 변형으로 말해야 한다.

**레코드와 스텝이 그 이름이다.** `polyasm-format` 이 자기 형식을 `Record` 와 `Step` 으로 부르므로 두 이름이 표준 명사다. 이 문서가 앞서 `Function` 과 `Instruction` 을 쓴 자리는 `Record` 와 `Step` 으로 읽는다.

**`attributes` 는 요청이다.** `.poly` 의 각 클로저와 함수와 블록은 자기가 어느 `Always` 조건을 충족한다고 적을 수 있다. 그 값은 **신뢰가 0이다.** Dev 가 만든 것이고, 직렬화되고 나면 누구든 쓸 수 있는 바이트다. Ops 는 `attributes` 를 **오프로딩 요청**으로만 받아들이며, `.poly` 안의 모든 항목과 실행 로직에 대해 신뢰 0을 가정한다.

그러므로 `Placement` 는 `attributes` 를 후보를 좁히는 데만 쓰고, 그 함수가 정말로 그 조건을 충족하는지는 Ops 쪽이 IR 을 걸어 스스로 확인한다. 확인하는 자리는 plugin 이다. plugin 이 IR 을 읽고 판정하며, 판정이 요청과 어긋나면 요청이 진다. 증명은 소스에서 Dev 를 돕고, 바이트가 된 뒤에는 Ops 가 다시 세운다.

증명을 적지 않은 frontend 는 빈 집합을 답하고 그 함수는 집에 남는다. **모르는 것과 안 되는 것이 같은 답을 가지므로** 증명 없는 frontend 도 정상 동작하고, 요청이 붙고 Ops 가 확인한 만큼 가속이 열린다.

벤치마킹은 plugin 을 전부 비활성화한 채 돌고, 모든 코드는 호스트에 남는다.

**`Plugin` 의 창구가 `Capabilities` 뿐인 것**은 경계의 정의다. `Machine` 을 이름하는 plugin 은 이미 backend 다.

**`Placement` 가 `Capabilities` 슬라이스를 받는 것**이 plugin 과의 차이다. Plugin 은 하나를 보고 되는지를 답하고, 배치는 여럿을 놓고 고른다. 셋이 결정을 만든다. 가겠다는 요청(`attributes`, 신뢰 0이며 plugin 이 확인한다), 그 장치가 할 수 있는가(`Capabilities`), 옮길 값이 있는가(Cost, `LANG.md` 14 항과 `paper-indis-2026` 의 방정식, 경계 비용 포함). `machine_for` 는 언제나 답을 낸다. 정하지 못하면 `Placed::Interpreted` 를 답한다. 어떤 가속기도 받지 않는 함수는 집에 남으며, Interpret 가 최종 fallback 이므로 정책은 완전하다.

**`Machine` 의 진입점이 둘인 것**이 GPU/DPU 를 담는 방법이다. `region` 의 기본 구현은 `select` 를 차례로 부르고, 순차 기계는 기본 구현을 그대로 쓴다. GPU/DPU 는 `region` 을 직접 구현해 커널 하나를 통째로 받는다. 순차성은 기본 구현의 성질이지 trait 의 요구가 아니므로 비순차 기계가 trait 을 깨뜨릴 자리가 없다. `finish` 가 바이트 방출이며, machine 이 모든 frontend 의 emit 역할을 가져간다는 사실이 이 한 메소드에 적혀 있다. Frontend 는 소스 의미론을 PolyASM 의 연산 어휘로 옮기고 자기 SSA 를 PolyASM 레지스터에 배정하는 데서 멈춘다. 그래서 `polytime-machine-polyasm` 이 `.poly` 인코더가 사는 곳이고, `.rs` → `.wasm` 이 Rust frontend 에 wasm 지식 한 줄 없이 성립한다.

**커널 eBPF 와 uBPF 의 차이는 전부 `Capabilities` 와 `Attributes` 로 표현된다.** ground, heap, 창 크기, 프레임, 호출 깊이, 부호 있는 나눗셈은 이미 필드가 있다. 검증기가 존재하는 이유인 나머지 둘도 필드로 갖는다. `instruction_limit: Option<u32>` 와 `bounded_loops: bool`. 이 둘이 없으면 무한 루프를 가진 바디가 커널 machine 에 배치되고 로더에 가서야 거부되므로, 배치가 시도로 내려앉는다. 루프가 유계임은 증명이므로 `Attributes` 의 `BOUNDED_LOOPS` 가 짝을 이룬다.

**`Demands::met_by` 는 `host_call` 과 `indirect_call` 을 반드시 읽는다.** 그 둘을 빠뜨리면 호스트를 부르는 record 가 GPU 에 배치되고 한 directive 뒤에 거부된다. 배치가 답한 machine 이 그 record 를 실제로 받는다는 것이 `Placement` 전역성의 전제이므로, `met_by` 는 모든 demand 를 읽는다.

**비순차 기계가 필요로 하는 것들도 필드다.** `region` 만으로는 부족하다. GPU 가 빠른 이유는 같은 순서를 수천 레인이 동시에 밟는 것인데 trait 에 무엇이 병렬인지가 없다. 그래서 `Capabilities` 는 `lanes`(실행 폭), `spaces`(주소 공간 수), `atomic_scope`(원자 연산이 닿는 범위), `entry: Entered | Triggered`(진입인가 디스크립터인가), `registered_window: bool`(버스에 등록된 창인가)를 갖는다. warp 이 균일한 분기인지는 그래프 최적화가 증명하는 성질이므로 `Attributes` 의 `UNIFORM_BRANCH` 다. 그리고 **record 는 끝났다 다시 시작할 수 있어야 한다**, GPU 는 커널이 호스트를 부를 수 없어서, DPU 는 doorbell 과 완료 폴링 사이에 다른 스레드를 돌려야 해서 같은 것을 요구한다. 중단과 재개는 이미 PolyASM 에 있다: work 수명주기의 `poll` 이 `Pending` 을 답하는 것이 곧 중단과 재개이며, 이음매는 그 위에 선다.

**`Machine` 은 `&mut [T]` 와 `const usize` 제네릭 위에 선다.**

## `Guard` 와 `Plugin`, 읽는 절반과 쓰는 절반

검증과 재작성은 다른 일이며 서명이 둘을 갈라 말한다. `transform` 은 IR 을 고치므로 `P` 를 필요로 하고, `admits_*` 와 `refuse` 와 `settled` 는 `P` 없이 답한다. **backend 는 읽는 절반만 쓴다**, 어떤 backend 도 `transform` 을 부르지 않으므로, 하나로 묶으면 backend 가 쓰지도 않는 `P` 를 서명에 끌고 다니게 된다.

`Guard` 는 IR 을 이름하지 않는 읽는 절반이며, 이 저장소가 이미 `guard-fuel`, `guard-bounds` 로 쓰는 그 어휘다. `Plugin<P>: Guard` 가 거기에 `transform` 을 더한다. Backend 는 `impl Guard` 를 받고, plugin 을 조립하는 쪽만 `P` 를 안다.

## 이음매

**교차 machine 호출은 host 매개 호출로 접는다.** 오프로딩된 함수를 host 연산과 같은 경계로 진입시키면 `polyasm-format::syscall` 의 ABI 를 그대로 쓰고, 어느 machine 도 상대의 호출 규약을 알 필요가 없다. 비용은 `Placement` 의 `from` 이 구조적으로 처리한다.

## 전 구간 규약

- trait 이름은 널리 알려진 표준 명사다. 아무것도 하지 않는 구현은 `()` 다.
- PolyASM 바이트코드 spec 상수의 정의처는 `polyasm-format` 이다.
- 타입 매개변수는 trait 에 산다. `dyn` 으로 저장하는 trait 은 object-safe 를 유지하고 `&mut T` / `Box<T>` 포괄 구현을 제공한다.
- **모든 crate 가 `src/consts.rs` 와 `src/global.rs` 를 갖는다.** 담을 것이 없는 crate 에서는 비어 있음을 모듈 문서가 말한다. `const` 의 집은 `src/consts.rs`, `static` 의 집은 `src/global.rs` 이고, vis → 알파벳 순으로 정렬하며 항목 사이에 빈 줄이 하나 있고 각각이 무엇이며 왜 그 값을 갖는지를 문서화한다. **정렬 단위는 속성과 항목을 묶은 블록이다.**
- 구현체 옵션은 각 crate 의 clap struct 로 `long` + `env` + 기본값을 갖고, **기본값은 `crate::consts::_` 를 가리킨다.** 튜닝 값도 상수이고 상수의 집은 `consts.rs` 다.
- `cfg` 분기의 유일한 자리는 `polytime-runtime` 의 feature/noop 선택이다.
- **panic 은 polyasm 과 polytime 어디에도 자리가 없다.** `unwrap`, `expect`, `panic!`, `unreachable!`, `todo!`, `unimplemented!`, 그리고 덫이 되는 색인과 슬라이싱은 전부 실패를 값으로 답하는 형태가 된다. 실패는 호출자가 읽는 `Result` 이고, 색인은 `get` 이며, 타입이 이미 배제한 경우도 `Result` 로 답한다. 시험 코드는 단언을 그대로 쓴다.
- 오류는 `wasm-direct-core` 의 `Result` / `error!` / `bail!` 로 나른다. 로그는 `tracing` 이며 `tracing` 과 `tracing-debug` feature 로 gate 한다.
- 의존은 `{ workspace = true }` 이고 `path` 의 자리는 워크스페이스 루트다. 각 crate 가 자기 `[features]` 에 `default = []` 를 적는다.
- 줄 주석의 유일한 자리는 `// SAFETY:` 이며, `unsafe` 블록마다 왜 안전한지를 그 자리에 적는다.
- **crate 경계를 넘는 작은 함수는 `#[inline]` 을 단다.** 제네릭 함수는 호출하는 crate 에서 단형화되므로 이미 후보이지만, 비제네릭 함수의 본문은 LTO 없이는 그 crate 안에만 보인다. 이 파이프라인은 crate 를 가로지르는 trait 구현으로 조립되므로 `Program::instruction`, `Machine::select`, `Guard::admits_*` 같은 호출이 뜨거운 루프 안의 진짜 호출이 된다. 접근자, 위임, `()` 구현처럼 본문이 한 줄인 것에는 반드시 단다. 본문이 크고 한 자리에서만 불리는 함수는 그대로 둔다.

- **없을 수 있는 값은 `Option<T>` 다.** 값 하나와 유효성을 말하는 불리언 하나를 나란히 두는 대신 타입 하나가 둘을 말한다. `paged: bool` 과 `page_bytes: u32` 처럼 두면 `paged: false, page_bytes: 4096` 이라는 표현 가능한 거짓말이 생기고, 읽는 쪽마다 둘을 함께 확인해야 하며, 한쪽만 갱신하는 변경이 조용히 통과한다. `page_bytes: Option<u32>` 는 그 상태를 아예 표현하지 못한다. 같은 규칙이 `counted: bool` 과 사이클 수, 그리고 값의 부재가 의미를 갖는 모든 자리에 적용된다. **부재는 타입이 말한다.**

- **`0` 과 `MAX` 는 그냥 수다.** `NO_STEP = u32::MAX`, `NO_INDEX`, `page_bytes = 0`, `LINK_REGISTER_SENTINEL` 처럼 어떤 값을 "없음"으로 읽는 관습은 동반 플래그와 같은 결함이다. 그 값이 진짜로 나올 수 있는 자리에서는 구분이 사라지고, 확인하지 않은 경로는 센티널을 데이터로 다루며, 산술 한 번이 조용히 유효한 값을 없음으로 바꾼다. 없음은 `Option<T>` 이고, 열린 집합은 열거형이다. 센티널은 **바이트코드 인코딩이 요구할 때만** 존재하며, 디코드 경계에서 `Option` 이 되어 경계 안쪽에 머문다.

  **상수의 이름은 값이 무엇을 뜻하는지 말한다.** `ZERO`, `ONE` 처럼 값을 그대로 읽은 이름은 리터럴 금지를 만족하는 대신 피해 가며, 문서 주석이 이미 옳은 이름을 담고 있는 경우가 대부분이다. `b'0'` 은 `ASCII_DIGIT_ZERO` 이고, `LANGUAGE_NONE: &str = ""` 은 `Option<&str>` 이다. 판단선은 하나다. 필드마다 값이 정직하게 읽히는 빈 집계와 빈 비트 집합은 그 자체로 값이므로 상수로 남고, "여기 아무것도 없다" 를 뜻하려고 고른 값은 부재이므로 `Option<T>` 가 된다.

  **`as`, `::MAX`, `::MIN`, `0`, 그리고 이름 없는 리터럴은 영구 감시 대상이다.** 규칙은 한 번 훑고 끝나는 종류를 넘어선다. 새 코드가 들어올 때마다 다시 들어오며, 실제로 이 저장소에서 규칙을 적은 지 한 시간 안에 조정자 자신이 `u64::MAX` 를 지시했다. **어떤 작업이든 그 다섯을 훑는 것이 포함된다.** 리터럴은 그 값이 왜 그 값인지를 이름과 문서가 말하는 `consts.rs` 의 상수가 되고, 남는 것은 그 자리에서만 뜻을 갖는 색인과 길이뿐이다.

- **수치 변환은 `wasm_direct_core::primitive::Primitive` 를 지난다.** 결과가 무엇인지 이름이 말하는 형태를 쓴다. 변환이 타입으로 이미 무손실인 자리는 `ShortPrimitive::to_usize` 와 `BigPrimitive::from_usize` 가 답한다. 두 trait 의 경계가 곧 손실이 없다는 증명이므로 그 자리에서 `Option` 을 답하는 것은 있지도 않은 실패를 지어내는 일이다. 좁아질 수 있는 자리는 `try_to_usize` 와 `try_from_usize` 가 `Option` 을 답하고 호출자가 그 경우를 다룬다. 경계가 구성으로 이미 증명된 자리는 `to_usize_unchecked` 와 `from_usize_unchecked` 를 `unsafe` 블록 안에서 쓰고 `// SAFETY:` 한 줄이 무엇이 증명하는지 적는다. 증명된 경계를 `Result` 로 바꾸면 호출자가 지어낸 실패를 끝까지 나르게 된다. 포화가 옳은 자리에만 `to_usize_or_max` 를 쓰고, `to_u64`·`to_signed`·`to_unsigned` 처럼 폭이나 부호가 정해진 자리에는 그 이름들을 쓴다. `as` 는 어디에도 등장할 자리가 없고 우회로도 없다. 한 글자가 잘라내기와 부호 재해석과 포화 손실을 모두 덮는데 그 셋은 서로 다른 결정이며, `u64` 를 `u32` 로 `as` 하는 코드는 자르겠다고 말한 적 없이 자른다. **경계에서 값을 잃을지 여부는 호출자가 이름으로 밝힌다.**

- **`impl` 안의 메소드 사이에는 빈 줄이 하나 있다.** 두 메소드가 붙어 있으면 어디서 하나가 끝나고 다음이 시작하는지를 문서 주석의 위치가 결정하고, 정렬과 삽입은 속성을 엉뚱한 항목 위에 올려놓는다. `use` 와 `mod <ident>;` 는 목록이므로 묶여 있다.

- **모든 항목이 `///` 문서 주석을 갖는다.** 메소드, 연관 타입, 연관 상수, 타입, 함수, `const`, `static` 전부. 무엇인지에 더해 **왜 그러한지**를 적는다. 상수는 왜 그 값인지, 메소드는 왜 그 서명인지, 연관 타입은 왜 구현체가 답하는지. 되돌리려는 사람이 무엇을 깨뜨리는지 알 수 있게 하는 것이 문서 주석의 목적이다.
- **문서 주석은 안내다.** 코드는 바뀌고 주석은 따라 바뀌지 않으므로, **증거는 측정과 컴파일러와 테스트다.** 문서 주석은 무엇을 볼지 알려주고, 무엇이 참인지는 측정과 컴파일러와 테스트가 정한다.
- 벤치마크 시나리오 이름과 호스트 하네스 이름 규약은 하네스의 것이다. 픽스처는 `tests/` 에 살며 시험하는 모양으로 이름한다.
- 툴체인 빌드는 `hack/polytime/install-toolchain.sh` 하나다.
- 런타임은 전부 이 저장소의 것이다, wasm fallback 도, uBPF 도, Verilog 에뮬레이터도 직접 만든다.
