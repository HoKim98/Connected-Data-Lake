# LLVM frontend와 PolyASM·AOT 호출 ABI

LLVM frontend는 Rust의 LLVM 자료형·명령을 PolyASM 값과 메모리 연산으로 낮춘다. LLVM AOT는 같은 PolyASM을 native 함수 프레임에 배치한다.

| 관계 | 구현 |
|---|---|
| 타입의 scalar 분해·인자 슬롯 | `contrib/polytime-frontend-llvm/src/lib.rs::flatten`, `src/lower.rs::place_registers` |
| LLVM 인자·주소·메모리 opcode | `contrib/polytime-frontend-llvm/src/lower.rs` |
| AOT 이미지·인자 mask | `contrib/polytime-llvm-aot/src/{image,frame}.rs` |
| native 명령·호출 | `contrib/polytime-llvm-aot/src/lower.rs` |
| 데이터 주소·record 배치 | `contrib/polytime-core/src/portable/link.rs` |

## Scalar slot과 선언 mask

`flatten`은 구조체를 필드 순서의 scalar 목록으로 만들고 128-bit 값은 하위·상위 I64 둘로 만든다. `lower.rs::slots`는 호출 규약의 bank별 번호를 매긴다: integer 값은 x 슬롯을, floating 값은 f 슬롯을 각자 0부터 센다(`polytime-core` `abi::initialize_arguments`, pulley `compute_arg_locs`와 같은 규칙). 매개변수 좌석, 호출 인자, `place_registers`, 답 읽기와 `ret`이 모두 이 번호를 쓴다. Integer bit i, floating bit 32+i가 AOT mask의 표현이고, `image.rs::declared_mask`는 같은 bank별 번호로 mask를 만든다.

| 선언 인자 | slot | mask bit |
|---|---|---|
| 첫 pointer | x0 | 0 |
| 둘째 u64 | x1 | 1 |
| 셋째 f32 | f0 | 32 |
| 넷째 pointer | x2 | 2 |

`prologue.classes`는 각 인자의 폭·bank를 소유하고 spill·reload에 같은 자료형을 적용한다. 추가 인자는 frame 전달 규칙을 사용한다. 반환값도 scalar 목록으로 분해한다. 직접 호출 opcode `Call/Call1/Call2/Call3/Call4`는 인자 창을 표현하며 AOT dataflow가 각 명령의 read/write와 함수 ABI를 연결한다.

## 좁은 정수와 벡터

LLVM 선언 폭 b와 PolyASM 명령의 저장 폭은 별도로 적용한다. b<32인 bitwise 상수는 `constant & ((1<<b)-1)`이다. Signed shift/div/rem/min/max는 b-bit 부호 확장, unsigned 연산은 b-bit 0 확장을 사용한다. `switch` 조건과 case는 하위 b-bit 패턴을 비교한다. `arithmetic_operand`는 좌측 shift `32-b`와 같은 크기의 산술·논리 우측 shift로 확장을 구성한다. `i1 true=1`, `i8 -1=255`, `i16 -1=65535`다. BF16 sampler의 `((bits as i16)>>15) as u16`은 음수 입력에서 `0xffff`를 산출한다.

128-bit 벡터 값은 thread-local 32개 register 배열에 놓인다. 상수·splat·삽입·추출·비교·shift·재배열과 벡터 메모리 연산은 LLVM 연산의 자료형·정렬을 유지한다. `Fexp32`는 `wasm-direct-core/src/math/consts.rs`의 상수를 사용하고, binary64 `x×log2(e)` 반정수를 0에서 먼 정수로 반올림한다. `r=x−n×ln(2)`의 Taylor 합과 `2^n`의 곱을 FP32로 변환한다. 특수 입력 범위는 `ELEMENTARY_EXP_*` 상수와 PolyASM 명령이 정의한다.

## 주소·메모리

GEP는 `base+index×stride+displacement`다. LLVM 자료 배치가 구조체 field offset과 원소 크기를 제공한다. `element_pointer`의 `holding`은 주소식 입력을, `define`은 SSA 결과를, `guard`는 결과 destination을, `take`는 보호 집합 밖의 임시 register를, `unhold`는 호출자 소유 보호 상태를 다룬다. 32-bit 주소는 `element_pointer32`, 64-bit 주소는 index 선언 폭의 sign/zero extension을 사용한다.

`memory_copy`는 source·destination을 보호하면서 count 8·64에 `MemoryCopy8/MemoryCopy64`, 가변 count에 세 register의 `MemoryCopy`를 쓴다. `memory_move`, `memory_set`, `memory_compare`도 주소·길이·결과를 명시한 operand로 보유한다. Atomic 주소는 `ATOMIC_ADDRESS_BYTES=8`이며 64-bit base와 signed 32-bit displacement를 합친다. 32-bit guest pointer는 0 확장으로 이 주소식에 들어간다.

## 데이터·함수 주소

`Bodies::open`과 `image::open`은 pointer 폭에 맞는 `stack_base_for(width)`를 사용한다. `LinkedAddress`, `DataPlacement`, `Reach`는 데이터 주소와 record 범위를 연결한다. `DataAddress` payload는 destination 1 B, data ordinal 4 B, offset 4 B의 9 B이고 opcode 2 B를 합친 명령은 11 B다. 32-bit 주소는 ordinal 자리의 실제 주소다. 32-bit 폭을 넘는 주소는 `Xconst64`와 8-byte immediate로 표현한다. 코드 relocation offset은 destination offset+1, data 내부 `Absolute64`는 8-byte 전체 주소다.

함수 값은 PolyASM 함수 PC다. `FunctionAddress`와 data에 저장한 함수 relocation은 같은 guest 주소 체계를 쓴다. 간접 호출 dispatcher는 guest PC를 native entry에 연결한다. AOT의 `addressed` 집합과 `by_record` 표가 이 연결을 소유한다.

## Heap과 offload entry

`module.rs`의 `polytime_heap_alloc/polytime_heap_dealloc`은 일반 heap lifecycle의 C ABI `unsafe extern "C" fn(*mut [u64;3])->u32`를 쓴다. 할당 word는 `[size,alignment,0]`, 해제 word는 `[address,size,alignment]`다. 할당 결과 word0은 guest 주소이고 native 결과는 상태다. `PolytimeWork::alloc_uninit`은 guest 주소를 `memory.base+address`에 연결한다. `AotAllocation`은 주소·크기·정렬·module·mapping을 소유한다.

NPU offload binding의 정확한 키는 `(caller_record,call_pc,callee_record)`다. AOT entry는 `entry(file,memory,context)`이며 file word0은 guest word 배열 주소, memory는 guest base, context는 module 소유 호출 문맥이다. Entry 상태 `polytime_machine_host::library::OFFLOAD_DECLINED`는 장치 작업 0회의 CPU 경로 표지이고, 호출 위치는 그 표지에서 같은 callee record를 일반 호출로 실행한다. AOT flow 분석은 binding 호출 위치를 일반 호출로 기록한다. load·store는 게이트 0회이고 장치 보유 page의 보호가 그 접근을 받는다([GATEWAY_HOST_VISIBILITY.md](GATEWAY_HOST_VISIBILITY.md)). Host 접근 게이트 `observe_guest_range`는 2048 B 이상의 `MemorySet`·`MemoryCopy/MemoryMove`와 heap 해제 호출에 남는다: 원본 범위(bit 60), 목적지 범위(bit 63·60, 덮인 tensor 기록을 D2H 0회로 무효화하는 `offload.rs::overwrite`), 연산 직후의 닫기(bit 61) 순서다. 이 ABI는 [GATEWAY_RESIDENT.md](GATEWAY_RESIDENT.md)의 stage·bucket 배치에 연결된다.

## Frame-save 보존 집합

`lower.rs::Registers`는 함수가 쓰는 R16..R31을 `PushFrameSave` 보존 mask로 모은다. `hand()`가 넘긴 register는 `unfiled` bit로 남고, 같은 번호를 float 값이 filing해도 integer 보존 집합에 들어간다(`handed_bank`). frame 주소처럼 integer 값을 직접 받은 register(filing 0회)도 callee가 저장·복원한다. 원시 AArch64 lowering에서 호출자의 row stride 같은 값이 이 보존 집합으로 남는다.

Frame-save word는 integer file만 지정하므로 호출을 건너 읽히는 floating·vector 값은 정의 지점의 frame slot에 놓인다(`seat_across`, plan의 `unsaved_across`, calling body의 floating 매개변수). 호출을 건너는 aggregate field는 bank 좌석을 받고, floating field가 있거나 bank가 소진되면 전체가 frame slot에 놓인다(`define_spread`, `strew_at_definition`). AOT는 R0..R15와 모든 floating register를 호출의 답 집합으로 다룬다(`flow.rs::ANSWER_MASK`).

```sh
rg -n 'flatten|place_registers|declared_mask|arithmetic_operand|element_pointer' contrib/polytime-frontend-llvm/src contrib/polytime-llvm-aot/src
rg -n 'LinkedAddress|Xconst64|Absolute64' contrib/polytime-core/src/portable/link.rs
```
