# RNGD Command Encoding Specification

**목차**

- [1. Format and Interpretation](#section-1)
- [2. Opcode Space](#section-2)
- [3. Command Definitions](#section-3)
- [4. Core Record Layout](#section-4)
- [5. Reference](#section-5)


<a id="section-1"></a>

## 1. Format and Interpretation

본 사전은 opcode 값, operand bit, canonical encoding과 명령별 호출 표현을 정의한다.
word는 LE u32, opcode는 bits 31:25다. 일반 register index는 6 bit다.
exact field는 명령별 표가 우선한다. 필드 범위를 초과하는 값은 encoder 오류다.

MBZ mask는 encoder의 canonical 표현을 정의한다. 모든 실리콘의 Reserved 판정과
동일하지 않다. reset, 전체 device fault 및 임의 operand의 효과는 별도 근거가
없으면 미정이다. queue retirement는 산술·메모리 data effect와 별개다.

<a id="section-2"></a>

## 2. Opcode Space

아래 outcome은 operand index [0,0,0,0] / [0,1,2,3]와 option clear/set의
정의된 stimulus에 대한 자료다. poll budget 소진을 Reserved로 분류하지 않는다.
이름 미정인 값은 임의 mnemonic 또는 NOP로 치환해서는 안 된다.

| Opcode hex / dec | 이름 | 표현 근거 | Stimulus outcome |
| --- | --- | --- | --- |
| 00h / 0 | Nop | pinned software encoding | Retired; Retired; Retired; Retired |
| 01h / 1 | ImmToSfr | pinned software encoding | Retired; Retired; Retired; Retired |
| 02h / 2 | SetSfrFromRegister | pinned software encoding | Retired; Retired; Retired; Retired |
| 03h / 3 | 미정 | requires architecture evidence | Retired; Retired; Retired; Retired |
| 04h / 4 | LoadSfrFromMemory | pinned software encoding | Pending; Pending; Pending; Pending |
| 05h / 5 | LoadSfr | pinned software encoding | Retired; Pending; Retired; Pending |
| 06h / 6 | 미정 | requires architecture evidence | Retired; Pending; Retired; Pending |
| 07h / 7 | Stall | pinned software encoding | Retired; Retired; Retired; Retired |
| 08h / 8 | ParallelMemSet | pinned software encoding | Retired; Retired; Retired; Retired |
| 09h / 9 | 미정 | requires architecture evidence | Retired; Retired; Retired; Retired |
| 0ah / 10 | ParallelCopy | pinned software encoding | Retired; Pending; Retired; Pending |
| 0bh / 11 | LoadTable | pinned software encoding | Retired; Pending; Retired; Pending |
| 0ch / 12 | LoadRegisterFile | pinned software encoding | Retired; Pending; Retired; Pending |
| 0dh / 13 | LoadVectorRegisterFile | pinned software encoding | Retired; Pending; Retired; Pending |
| 0eh / 14 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 0fh / 15 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 10h / 16 | Execute | pinned software encoding | Retired; Pending; Retired; Retired |
| 11h / 17 | Wait | pinned software encoding | Pending; Retired; Retired; Retired |
| 12h / 18 | Interrupt | pinned software encoding | Retired; Retired; Retired; Retired |
| 13h / 19 | DMA | public runtime header constant | Retired; LaunchFailed; Retired; LaunchFailed |
| 14h / 20 | 미정 | requires architecture evidence | Retired; Retired; Retired; Retired |
| 15h / 21 | WAIT_INTERRUPT | public runtime header constant | Retired; Retired; Retired; Retired |
| 16h / 22 | DmaWide | pinned software encoding | Retired; LaunchFailed; Retired; LaunchFailed |
| 17h / 23 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 18h / 24 | Profile | pinned software encoding | Retired; Retired; Retired; Retired |
| 19h / 25 | ProfileImmediate | pinned software encoding | Retired; Retired; Retired; Retired |
| 1ah / 26 | ProfileFlush | pinned software encoding | Retired; Retired; Retired; Retired |
| 1bh / 27 | SetProfileId | pinned software encoding | Pending; Pending; Pending; Pending |
| 1ch / 28 | SetProfileIdImmediate | pinned software encoding | Pending; Pending; Pending; Pending |
| 1dh / 29 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 1eh / 30 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 1fh / 31 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 20h / 32 | Add | pinned software encoding | Pending; Pending; Pending; Pending |
| 21h / 33 | AddImmediate | pinned software encoding | Pending; Pending; Pending; Pending |
| 22h / 34 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 23h / 35 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 24h / 36 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 25h / 37 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 26h / 38 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 27h / 39 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 28h / 40 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 29h / 41 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 2ah / 42 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 2bh / 43 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 2ch / 44 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 2dh / 45 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 2eh / 46 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 2fh / 47 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 30h / 48 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 31h / 49 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 32h / 50 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 33h / 51 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 34h / 52 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 35h / 53 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 36h / 54 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 37h / 55 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 38h / 56 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 39h / 57 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 3ah / 58 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 3bh / 59 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 3ch / 60 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 3dh / 61 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 3eh / 62 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 3fh / 63 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 40h / 64 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 41h / 65 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 42h / 66 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 43h / 67 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 44h / 68 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 45h / 69 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 46h / 70 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 47h / 71 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 48h / 72 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 49h / 73 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 4ah / 74 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 4bh / 75 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 4ch / 76 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 4dh / 77 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 4eh / 78 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 4fh / 79 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 50h / 80 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 51h / 81 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 52h / 82 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 53h / 83 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 54h / 84 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 55h / 85 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 56h / 86 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 57h / 87 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 58h / 88 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 59h / 89 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 5ah / 90 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 5bh / 91 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 5ch / 92 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 5dh / 93 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 5eh / 94 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 5fh / 95 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 60h / 96 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 61h / 97 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 62h / 98 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 63h / 99 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 64h / 100 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 65h / 101 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 66h / 102 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 67h / 103 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 68h / 104 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 69h / 105 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 6ah / 106 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 6bh / 107 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 6ch / 108 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 6dh / 109 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 6eh / 110 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 6fh / 111 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 70h / 112 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 71h / 113 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 72h / 114 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 73h / 115 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 74h / 116 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 75h / 117 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 76h / 118 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 77h / 119 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 78h / 120 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 79h / 121 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 7ah / 122 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 7bh / 123 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 7ch / 124 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 7dh / 125 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 7eh / 126 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |
| 7fh / 127 | 미정 | requires architecture evidence | Pending; Pending; Pending; Pending |

<a id="section-3"></a>

## 3. Command Definitions

공통 precondition은 operand register·descriptor·SFR·메모리 소유권과 publication 순서다. 완료는 CONTROL의 Wait/Interrupt 계약을 따른다.

### 3.1. Nop (00h)

| 항목 | 정의 |
| --- | --- |
| 기능/피연산자 | Consume an instruction without modifying operand registers. |
| 인코딩 호출 | Instruction::Nop; Instruction::encode() |
| 입력 예 | none |
| 기대 word | 0x00000000 |
| LE bytes | 00 00 00 00 |
| MBZ mask | 01ffffffh |
| 장치 완료 | 정의된 operand/SFR 및 CONTROL의 completion 계약 필요 |
| 오류 | 범위 초과는 encoder 오류; 장치 fault code 전체는 미정 |

추가 operand field 없음.

```rust
use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction;
(Instruction::Nop).encode()?
```

예제의 기대 결과는 byte 표현이다. 전체 유효 입력의 수치 결과를 의미하지 않는다.

### 3.2. ImmToSfr (01h)

| 항목 | 정의 |
| --- | --- |
| 기능/피연산자 | A six-bit operand index and a 19-bit literal; target selection and SFR write effect require execution evidence. |
| 인코딩 호출 | Instruction::ImmToSfr; Instruction::encode() |
| 입력 예 | register 1; immediate 42 |
| 기대 word | 0x0208002a |
| LE bytes | 2a 00 08 02 |
| MBZ mask | 00000000h |
| 장치 완료 | 정의된 operand/SFR 및 CONTROL의 completion 계약 필요 |
| 오류 | 범위 초과는 encoder 오류; 장치 fault code 전체는 미정 |

| Bits | 폭 | 이름 | 범위 |
| --- | --- | --- | --- |
| 24:19 | 6 | operand_0 | [0,63] |
| 18:0 | 19 | immediate | [0,524287] |

```rust
use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction;
(Instruction::ImmToSfr { operand: 1, immediate: 42 }).encode()?
```

예제의 기대 결과는 byte 표현이다. 전체 유효 입력의 수치 결과를 의미하지 않는다.

### 3.3. SetSfrFromRegister (02h)

| 항목 | 정의 |
| --- | --- |
| 기능/피연산자 | Two register indices; SFR destination and data interpretation require execution evidence. |
| 인코딩 호출 | Instruction::SetSfrFromRegister; Instruction::encode() |
| 입력 예 | registers [1,2] |
| 기대 word | 0x04084000 |
| LE bytes | 00 40 08 04 |
| MBZ mask | 00001fffh |
| 장치 완료 | 정의된 operand/SFR 및 CONTROL의 completion 계약 필요 |
| 오류 | 범위 초과는 encoder 오류; 장치 fault code 전체는 미정 |

| Bits | 폭 | 이름 | 범위 |
| --- | --- | --- | --- |
| 24:19 | 6 | operand_0 | [0,63] |
| 18:13 | 6 | operand_1 | [0,63] |

```rust
use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction;
(Instruction::SetSfrFromRegister([1, 2])).encode()?
```

예제의 기대 결과는 byte 표현이다. 전체 유효 입력의 수치 결과를 의미하지 않는다.

### 3.4. LoadSfrFromMemory (04h)

| 항목 | 정의 |
| --- | --- |
| 기능/피연산자 | Read the map selected by the low 24 address bits and eight-bit count in a TUC register; the upper word selects the SFR destination. |
| 인코딩 호출 | Instruction::LoadSfrFromMemory; Instruction::encode() |
| 입력 예 | register 1 |
| 기대 word | 0x08080000 |
| LE bytes | 00 00 08 08 |
| MBZ mask | 0007ffffh |
| 장치 완료 | 정의된 operand/SFR 및 CONTROL의 completion 계약 필요 |
| 오류 | 범위 초과는 encoder 오류; 장치 fault code 전체는 미정 |

| Bits | 폭 | 이름 | 범위 |
| --- | --- | --- | --- |
| 24:19 | 6 | operand_0 | [0,63] |

```rust
use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction;
(Instruction::LoadSfrFromMemory(1)).encode()?
```

예제의 기대 결과는 byte 표현이다. 전체 유효 입력의 수치 결과를 의미하지 않는다.

### 3.5. LoadSfr (05h)

| 항목 | 정의 |
| --- | --- |
| 기능/피연산자 | Two registers with packed SFR arguments; address/count modes require execution evidence. |
| 인코딩 호출 | Instruction::LoadSfr; Instruction::encode() |
| 입력 예 | registers [1,2] |
| 기대 word | 0x0a084000 |
| LE bytes | 00 40 08 0a |
| MBZ mask | 00001fffh |
| 장치 완료 | 정의된 operand/SFR 및 CONTROL의 completion 계약 필요 |
| 오류 | 범위 초과는 encoder 오류; 장치 fault code 전체는 미정 |

| Bits | 폭 | 이름 | 범위 |
| --- | --- | --- | --- |
| 24:19 | 6 | operand_0 | [0,63] |
| 18:13 | 6 | operand_1 | [0,63] |

```rust
use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction;
(Instruction::LoadSfr([1, 2])).encode()?
```

예제의 기대 결과는 byte 표현이다. 전체 유효 입력의 수치 결과를 의미하지 않는다.

### 3.6. Stall (07h)

| 항목 | 정의 |
| --- | --- |
| 기능/피연산자 | Queue synchronization operand is a register index; the recorded native schedule uses register value 2. |
| 인코딩 호출 | Instruction::Stall; Instruction::encode() |
| 입력 예 | register 1 |
| 기대 word | 0x0e080000 |
| LE bytes | 00 00 08 0e |
| MBZ mask | 0007ffffh |
| 장치 완료 | 정의된 operand/SFR 및 CONTROL의 completion 계약 필요 |
| 오류 | 범위 초과는 encoder 오류; 장치 fault code 전체는 미정 |

| Bits | 폭 | 이름 | 범위 |
| --- | --- | --- | --- |
| 24:19 | 6 | operand_0 | [0,63] |

```rust
use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction;
(Instruction::Stall(1)).encode()?
```

예제의 기대 결과는 byte 표현이다. 전체 유효 입력의 수치 결과를 의미하지 않는다.

### 3.7. ParallelMemSet (08h)

| 항목 | 정의 |
| --- | --- |
| 기능/피연산자 | Three registers encode address bounds, fill bits and repeat geometry; the recorded candidate schedule has a failed completion. |
| 인코딩 호출 | Instruction::ParallelMemSet; Instruction::encode() |
| 입력 예 | registers [1,2,3] |
| 기대 word | 0x10084180 |
| LE bytes | 80 41 08 10 |
| MBZ mask | 0000007fh |
| 장치 완료 | 정의된 operand/SFR 및 CONTROL의 completion 계약 필요 |
| 오류 | 범위 초과는 encoder 오류; 장치 fault code 전체는 미정 |

| Bits | 폭 | 이름 | 범위 |
| --- | --- | --- | --- |
| 24:19 | 6 | operand_0 | [0,63] |
| 18:13 | 6 | operand_1 | [0,63] |
| 12:7 | 6 | operand_2 | [0,63] |

```rust
use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction;
(Instruction::ParallelMemSet([1, 2, 3])).encode()?
```

예제의 기대 결과는 byte 표현이다. 전체 유효 입력의 수치 결과를 의미하지 않는다.

### 3.8. ParallelCopy (0ah)

| 항목 | 정의 |
| --- | --- |
| 기능/피연산자 | Two registers encode copy geometry; overlap and stride semantics require execution evidence. |
| 인코딩 호출 | Instruction::ParallelCopy; Instruction::encode() |
| 입력 예 | registers [1,2] |
| 기대 word | 0x14084000 |
| LE bytes | 00 40 08 14 |
| MBZ mask | 00001fffh |
| 장치 완료 | 정의된 operand/SFR 및 CONTROL의 completion 계약 필요 |
| 오류 | 범위 초과는 encoder 오류; 장치 fault code 전체는 미정 |

| Bits | 폭 | 이름 | 범위 |
| --- | --- | --- | --- |
| 24:19 | 6 | operand_0 | [0,63] |
| 18:13 | 6 | operand_1 | [0,63] |

```rust
use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction;
(Instruction::ParallelCopy([1, 2])).encode()?
```

예제의 기대 결과는 byte 표현이다. 전체 유효 입력의 수치 결과를 의미하지 않는다.

### 3.9. LoadTable (0bh)

| 항목 | 정의 |
| --- | --- |
| 기능/피연산자 | Two packed arguments select table data; table geometry and lookup use require execution evidence. |
| 인코딩 호출 | Instruction::LoadTable; Instruction::encode() |
| 입력 예 | registers [1,2] |
| 기대 word | 0x16084000 |
| LE bytes | 00 40 08 16 |
| MBZ mask | 00001fffh |
| 장치 완료 | 정의된 operand/SFR 및 CONTROL의 completion 계약 필요 |
| 오류 | 범위 초과는 encoder 오류; 장치 fault code 전체는 미정 |

| Bits | 폭 | 이름 | 범위 |
| --- | --- | --- | --- |
| 24:19 | 6 | operand_0 | [0,63] |
| 18:13 | 6 | operand_1 | [0,63] |

```rust
use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction;
(Instruction::LoadTable([1, 2])).encode()?
```

예제의 기대 결과는 byte 표현이다. 전체 유효 입력의 수치 결과를 의미하지 않는다.

### 3.10. LoadRegisterFile (0ch)

| 항목 | 정의 |
| --- | --- |
| 기능/피연산자 | Four operand registers configure tensor-register fetch, conversion, layout and strides; the dense schedule loads packed BF16 weights from sliced SRAM. |
| 인코딩 호출 | Instruction::LoadRegisterFile; Instruction::encode() |
| 입력 예 | registers [1,2,3,4] |
| 기대 word | 0x18084188 |
| LE bytes | 88 41 08 18 |
| MBZ mask | 00000001h |
| 장치 완료 | 정의된 operand/SFR 및 CONTROL의 completion 계약 필요 |
| 오류 | 범위 초과는 encoder 오류; 장치 fault code 전체는 미정 |

| Bits | 폭 | 이름 | 범위 |
| --- | --- | --- | --- |
| 24:19 | 6 | operand_0 | [0,63] |
| 18:13 | 6 | operand_1 | [0,63] |
| 12:7 | 6 | operand_2 | [0,63] |
| 6:1 | 6 | operand_3 | [0,63] |

```rust
use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction;
(Instruction::LoadRegisterFile([1, 2, 3, 4])).encode()?
```

예제의 기대 결과는 byte 표현이다. 전체 유효 입력의 수치 결과를 의미하지 않는다.

### 3.11. LoadVectorRegisterFile (0dh)

| 항목 | 정의 |
| --- | --- |
| 기능/피연산자 | Four packed operands select vector-register loading; numerical interpretation requires execution evidence. |
| 인코딩 호출 | Instruction::LoadVectorRegisterFile; Instruction::encode() |
| 입력 예 | registers [1,2,3,4] |
| 기대 word | 0x1a084188 |
| LE bytes | 88 41 08 1a |
| MBZ mask | 00000001h |
| 장치 완료 | 정의된 operand/SFR 및 CONTROL의 completion 계약 필요 |
| 오류 | 범위 초과는 encoder 오류; 장치 fault code 전체는 미정 |

| Bits | 폭 | 이름 | 범위 |
| --- | --- | --- | --- |
| 24:19 | 6 | operand_0 | [0,63] |
| 18:13 | 6 | operand_1 | [0,63] |
| 12:7 | 6 | operand_2 | [0,63] |
| 6:1 | 6 | operand_3 | [0,63] |

```rust
use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction;
(Instruction::LoadVectorRegisterFile([1, 2, 3, 4])).encode()?
```

예제의 기대 결과는 byte 표현이다. 전체 유효 입력의 수치 결과를 의미하지 않는다.

### 3.12. Execute (10h)

| 항목 | 정의 |
| --- | --- |
| 기능/피연산자 | Start the SFR-configured units selected by the 16-bit bitmap in the selected main context; observed masks are 0x23, 0x27 and 0x2b. |
| 인코딩 호출 | Instruction::Execute; Instruction::encode() |
| 입력 예 | context false, main 0, units 0x27 |
| 기대 word | 0x20000027 |
| LE bytes | 27 00 00 20 |
| MBZ mask | 00000000h |
| 장치 완료 | 정의된 operand/SFR 및 CONTROL의 completion 계약 필요 |
| 오류 | 범위 초과는 encoder 오류; 장치 fault code 전체는 미정 |

| Bits | 폭 | 이름 | 범위 |
| --- | --- | --- | --- |
| 24:24 | 1 | context | [0,1] |
| 23:16 | 8 | main | [0,255] |
| 15:0 | 16 | units | [0,65535] |

```rust
use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction;
(Instruction::Execute { context: false, main: 0, units: 39 }).encode()?
```

예제의 기대 결과는 byte 표현이다. 전체 유효 입력의 수치 결과를 의미하지 않는다.

### 3.13. Wait (11h)

| 항목 | 정의 |
| --- | --- |
| 기능/피연산자 | Wait for the selected tensor-unit or DMA completion in the requested context and ID. |
| 인코딩 호출 | Instruction::Wait; Instruction::encode() |
| 입력 예 | context false, selector 1, ID 0 |
| 기대 word | 0x22010000 |
| LE bytes | 00 00 01 22 |
| MBZ mask | 00000000h |
| 장치 완료 | 정의된 operand/SFR 및 CONTROL의 completion 계약 필요 |
| 오류 | 범위 초과는 encoder 오류; 장치 fault code 전체는 미정 |

| Bits | 폭 | 이름 | 범위 |
| --- | --- | --- | --- |
| 24:24 | 1 | context | [0,1] |
| 23:16 | 8 | selector | [0,255] |
| 15:0 | 16 | id | [0,65535] |

```rust
use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction;
(Instruction::Wait { context: false, selector: 1, id: 0 }).encode()?
```

예제의 기대 결과는 byte 표현이다. 전체 유효 입력의 수치 결과를 의미하지 않는다.

### 3.14. Interrupt (12h)

| 항목 | 정의 |
| --- | --- |
| 기능/피연산자 | Runtime header identifies an interrupt command; handler and queue ownership effects require whole-model execution evidence. |
| 인코딩 호출 | Instruction::Interrupt; Instruction::encode() |
| 입력 예 | none |
| 기대 word | 0x24000000 |
| LE bytes | 00 00 00 24 |
| MBZ mask | 01ffffffh |
| 장치 완료 | 정의된 operand/SFR 및 CONTROL의 completion 계약 필요 |
| 오류 | 범위 초과는 encoder 오류; 장치 fault code 전체는 미정 |

추가 operand field 없음.

```rust
use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction;
(Instruction::Interrupt).encode()?
```

예제의 기대 결과는 byte 표현이다. 전체 유효 입력의 수치 결과를 의미하지 않는다.

### 3.15. DmaWide (16h)

| 항목 | 정의 |
| --- | --- |
| 기능/피연산자 | Four register indices select per-PE descriptor arguments; the verified PE0 schedule uses an aligned descriptor pointer and 0xffffffff inactive operands. |
| 인코딩 호출 | Instruction::DmaWide; Instruction::encode() |
| 입력 예 | registers [1,2,3,4] |
| 기대 word | 0x2c084188 |
| LE bytes | 88 41 08 2c |
| MBZ mask | 00000001h |
| 장치 완료 | 정의된 operand/SFR 및 CONTROL의 completion 계약 필요 |
| 오류 | 범위 초과는 encoder 오류; 장치 fault code 전체는 미정 |

| Bits | 폭 | 이름 | 범위 |
| --- | --- | --- | --- |
| 24:19 | 6 | operand_0 | [0,63] |
| 18:13 | 6 | operand_1 | [0,63] |
| 12:7 | 6 | operand_2 | [0,63] |
| 6:1 | 6 | operand_3 | [0,63] |

```rust
use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction;
(Instruction::DmaWide([1, 2, 3, 4])).encode()?
```

예제의 기대 결과는 byte 표현이다. 전체 유효 입력의 수치 결과를 의미하지 않는다.

### 3.16. Profile (18h)

| 항목 | 정의 |
| --- | --- |
| 기능/피연산자 | Register-selected profile data; counter, event and ordering effects require execution evidence. |
| 인코딩 호출 | Instruction::Profile; Instruction::encode() |
| 입력 예 | register 1 |
| 기대 word | 0x30080000 |
| LE bytes | 00 00 08 30 |
| MBZ mask | 0007ffffh |
| 장치 완료 | 정의된 operand/SFR 및 CONTROL의 completion 계약 필요 |
| 오류 | 범위 초과는 encoder 오류; 장치 fault code 전체는 미정 |

| Bits | 폭 | 이름 | 범위 |
| --- | --- | --- | --- |
| 24:19 | 6 | operand_0 | [0,63] |

```rust
use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction;
(Instruction::Profile(1)).encode()?
```

예제의 기대 결과는 byte 표현이다. 전체 유효 입력의 수치 결과를 의미하지 않는다.

### 3.17. ProfileImmediate (19h)

| 항목 | 정의 |
| --- | --- |
| 기능/피연산자 | Nine-bit profile kind and 16-bit ID; recorded event interpretation requires execution evidence. |
| 인코딩 호출 | Instruction::ProfileImmediate; Instruction::encode() |
| 입력 예 | kind 1, ID 42 |
| 기대 word | 0x3201002a |
| LE bytes | 2a 00 01 32 |
| MBZ mask | 00000000h |
| 장치 완료 | 정의된 operand/SFR 및 CONTROL의 completion 계약 필요 |
| 오류 | 범위 초과는 encoder 오류; 장치 fault code 전체는 미정 |

| Bits | 폭 | 이름 | 범위 |
| --- | --- | --- | --- |
| 24:16 | 9 | kind | [0,511] |
| 15:0 | 16 | id | [0,65535] |

```rust
use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction;
(Instruction::ProfileImmediate { kind: 1, id: 42 }).encode()?
```

예제의 기대 결과는 byte 표현이다. 전체 유효 입력의 수치 결과를 의미하지 않는다.

### 3.18. ProfileFlush (1ah)

| 항목 | 정의 |
| --- | --- |
| 기능/피연산자 | Operand-free profile flush encoding; buffer ownership and completion require execution evidence. |
| 인코딩 호출 | Instruction::ProfileFlush; Instruction::encode() |
| 입력 예 | none |
| 기대 word | 0x34000000 |
| LE bytes | 00 00 00 34 |
| MBZ mask | 01ffffffh |
| 장치 완료 | 정의된 operand/SFR 및 CONTROL의 completion 계약 필요 |
| 오류 | 범위 초과는 encoder 오류; 장치 fault code 전체는 미정 |

추가 operand field 없음.

```rust
use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction;
(Instruction::ProfileFlush).encode()?
```

예제의 기대 결과는 byte 표현이다. 전체 유효 입력의 수치 결과를 의미하지 않는다.

### 3.19. SetProfileId (1bh)

| 항목 | 정의 |
| --- | --- |
| 기능/피연산자 | Operand-free encoding; the source of the profile ID requires execution evidence. |
| 인코딩 호출 | Instruction::SetProfileId; Instruction::encode() |
| 입력 예 | none |
| 기대 word | 0x36000000 |
| LE bytes | 00 00 00 36 |
| MBZ mask | 01ffffffh |
| 장치 완료 | 정의된 operand/SFR 및 CONTROL의 completion 계약 필요 |
| 오류 | 범위 초과는 encoder 오류; 장치 fault code 전체는 미정 |

추가 operand field 없음.

```rust
use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction;
(Instruction::SetProfileId).encode()?
```

예제의 기대 결과는 byte 표현이다. 전체 유효 입력의 수치 결과를 의미하지 않는다.

### 3.20. SetProfileIdImmediate (1ch)

| 항목 | 정의 |
| --- | --- |
| 기능/피연산자 | Eight-bit kind, one context bit and 16-bit ID; profile state update requires execution evidence. |
| 인코딩 호출 | Instruction::SetProfileIdImmediate; Instruction::encode() |
| 입력 예 | kind 1, context false, ID 42 |
| 기대 word | 0x3802002a |
| LE bytes | 2a 00 02 38 |
| MBZ mask | 00000000h |
| 장치 완료 | 정의된 operand/SFR 및 CONTROL의 completion 계약 필요 |
| 오류 | 범위 초과는 encoder 오류; 장치 fault code 전체는 미정 |

| Bits | 폭 | 이름 | 범위 |
| --- | --- | --- | --- |
| 24:17 | 8 | kind | [0,255] |
| 16:16 | 1 | context | [0,1] |
| 15:0 | 16 | id | [0,65535] |

```rust
use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction;
(Instruction::SetProfileIdImmediate { kind: 1, context: false, id: 42 }).encode()?
```

예제의 기대 결과는 byte 표현이다. 전체 유효 입력의 수치 결과를 의미하지 않는다.

### 3.21. Add (20h)

| 항목 | 정의 |
| --- | --- |
| 기능/피연산자 | Three register indices; destination order, arithmetic width and flags require evidence. Recorded candidate schedules failed completion. |
| 인코딩 호출 | Instruction::Add; Instruction::encode() |
| 입력 예 | registers [1,2,3] |
| 기대 word | 0x40084180 |
| LE bytes | 80 41 08 40 |
| MBZ mask | 0000007fh |
| 장치 완료 | 정의된 operand/SFR 및 CONTROL의 completion 계약 필요 |
| 오류 | 범위 초과는 encoder 오류; 장치 fault code 전체는 미정 |

| Bits | 폭 | 이름 | 범위 |
| --- | --- | --- | --- |
| 24:19 | 6 | operand_0 | [0,63] |
| 18:13 | 6 | operand_1 | [0,63] |
| 12:7 | 6 | operand_2 | [0,63] |

```rust
use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction;
(Instruction::Add([1, 2, 3])).encode()?
```

예제의 기대 결과는 byte 표현이다. 전체 유효 입력의 수치 결과를 의미하지 않는다.

### 3.22. AddImmediate (21h)

| 항목 | 정의 |
| --- | --- |
| 기능/피연산자 | Two register indices and a 13-bit literal; destination order and literal extension require evidence. Recorded candidate schedules failed completion. |
| 인코딩 호출 | Instruction::AddImmediate; Instruction::encode() |
| 입력 예 | registers [1,2], immediate 42 |
| 기대 word | 0x4208402a |
| LE bytes | 2a 40 08 42 |
| MBZ mask | 00000000h |
| 장치 완료 | 정의된 operand/SFR 및 CONTROL의 completion 계약 필요 |
| 오류 | 범위 초과는 encoder 오류; 장치 fault code 전체는 미정 |

| Bits | 폭 | 이름 | 범위 |
| --- | --- | --- | --- |
| 24:19 | 6 | operand_0 | [0,63] |
| 18:13 | 6 | operand_1 | [0,63] |
| 12:0 | 13 | immediate | [0,8191] |

```rust
use polytime_machine_npu::arch::furiosa::rngd::instruction::Instruction;
(Instruction::AddImmediate { operands: [1, 2], immediate: 42 }).encode()?
```

예제의 기대 결과는 byte 표현이다. 전체 유효 입력의 수치 결과를 의미하지 않는다.

<a id="section-4"></a>

## 4. Core Record Layout

| 경로 | 값 |
| --- | --- |
| completion_block.bytes | 32 |
| completion_block.fields.interrupt_index | [0,4] |
| completion_block.fields.used_registers | [8,8] |
| completion_block.fields.used_descriptors | [16,8] |
| completion_block.fields.kind | [24,1] |
| dependency.bytes | 8 |
| dependency.fields.new_tail | [0,4] |
| dependency.fields.kind | [4,1] |
| field_format | [byte offset, byte width]; little endian; padding zero |

<a id="section-5"></a>

## 5. Reference

[rngd-instruction-semantics.json](../../../tests/reference/rngd-instruction-semantics.json) — word 및 operand 정의.
